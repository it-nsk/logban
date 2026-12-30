// Tests the command's Unix socket startup and signal shutdown.
package tests

import (
	"context"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"syscall"
	"testing"
	"time"
)

func TestSocket(t *testing.T) {
	dir := t.TempDir()
	binary, socket := filepath.Join(dir, "waf"), filepath.Join(dir, "s")
	buildWAF(t, binary)
	for _, sig := range []os.Signal{syscall.SIGTERM, os.Interrupt} {
		ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
		cmd := exec.CommandContext(ctx, binary, "-socket", socket)
		if err := cmd.Start(); err != nil {
			cancel()
			t.Fatal(err)
		}
		t.Cleanup(func() {
			cancel()
			if cmd.ProcessState == nil {
				_ = cmd.Wait()
			}
		})
		deadline := time.Now().Add(2 * time.Second)
		for time.Now().Before(deadline) {
			if info, err := os.Stat(socket); err == nil && info.Mode()&os.ModeSocket != 0 {
				break
			}
			time.Sleep(10 * time.Millisecond)
		}
		if info, err := os.Stat(socket); err != nil || info.Mode()&os.ModeSocket == 0 {
			t.Fatalf("waf did not create its Unix socket: %v", err)
		}
		client := http.Client{Timeout: time.Second, Transport: &http.Transport{
			DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
				return (&net.Dialer{}).DialContext(ctx, "unix", socket)
			},
		}}
		resp, err := client.Get("http://waf/")
		if err != nil {
			t.Fatal(err)
		}
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusNotFound {
			t.Fatalf("GET / returned %d, want 404", resp.StatusCode)
		}
		if err := cmd.Process.Signal(sig); err != nil {
			t.Fatal(err)
		}
		if err := cmd.Wait(); err != nil {
			t.Fatalf("waf did not stop cleanly after %v: %v", sig, err)
		}
		cancel()
		if _, err := os.Lstat(socket); !os.IsNotExist(err) {
			t.Fatalf("socket remains after %v: %v", sig, err)
		}
	}
}

func TestStartupJSON(t *testing.T) {
	dir := t.TempDir()
	binary, config := filepath.Join(dir, "waf"), filepath.Join(dir, "config.json")
	buildWAF(t, binary)
	if err := os.WriteFile(config, []byte(`{"socket":"relative.sock"}`), 0600); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(binary, "-config", config)
	cmd.Dir = dir
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	waitForSocket(t, cmd, filepath.Join(dir, "relative.sock"))
	_ = cmd.Process.Signal(os.Interrupt)
	if err := cmd.Wait(); err != nil {
		t.Fatalf("configured WAF shutdown: %v", err)
	}

	override := filepath.Join(dir, "override.sock")
	cmd = exec.Command(binary, "-config", config, "-socket", override)
	cmd.Dir = dir
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	waitForSocket(t, cmd, override)
	_ = cmd.Process.Signal(os.Interrupt)
	if err := cmd.Wait(); err != nil {
		t.Fatalf("overridden WAF shutdown: %v", err)
	}
	if _, err := os.Lstat(filepath.Join(dir, "relative.sock")); !os.IsNotExist(err) {
		t.Fatalf("config socket unexpectedly created: %v", err)
	}

	for name, data := range map[string]string{
		"malformed":            `{"socket":`,
		"unknown":              `{"socket":"x.sock","unexpected":true}`,
		"trailing":             `{"socket":"x.sock"} {}`,
		"null":                 `null`,
		"nft_queue_size_zero":  `{"socket":"x.sock","nft_queue_size":0}`,
		"nft_queue_size_large": `{"socket":"x.sock","nft_queue_size":1000001}`,
	} {
		t.Run(name, func(t *testing.T) {
			if err := os.WriteFile(config, []byte(data), 0600); err != nil {
				t.Fatal(err)
			}
			out, err := exec.Command(binary, "-config", config).CombinedOutput()
			if err == nil {
				t.Fatalf("startup accepted invalid config: %s", out)
			}
		})
	}
}

func TestStartupBotLimitsFalseOverridesConfig(t *testing.T) {
	dir := t.TempDir()
	binary, config := filepath.Join(dir, "waf"), filepath.Join(dir, "config.json")
	buildWAF(t, binary)
	if err := os.WriteFile(config, []byte(`{"socket":"waf.sock","bot_limits":true}`), 0600); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(binary, "-config", config, "-bot-limits=false")
	cmd.Dir = dir
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	socket := filepath.Join(dir, "waf.sock")
	waitForSocket(t, cmd, socket)
	client := unixHTTPClient(socket)
	for i := 0; i < 3; i++ {
		req, _ := http.NewRequest(http.MethodGet, "http://waf/check", nil)
		req.Header.Set("X-WAF-Client-IP", "192.0.2.9")
		req.Header.Set("X-WAF-Path", "/asset")
		req.Header.Set("User-Agent", "curl/8.0")
		resp, err := client.Do(req)
		if err != nil {
			_ = cmd.Process.Kill()
			t.Fatal(err)
		}
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			_ = cmd.Process.Kill()
			t.Fatalf("request %d got %d; explicit false did not override JSON", i+1, resp.StatusCode)
		}
	}
	_ = cmd.Process.Signal(os.Interrupt)
	if err := cmd.Wait(); err != nil {
		t.Fatalf("WAF shutdown: %v", err)
	}
}

func buildWAF(t *testing.T, binary string) {
	t.Helper()
	build := exec.CommandContext(t.Context(), "go", "build", "-buildvcs=false", "-o", binary, "../cmd/waf")
	if output, err := build.CombinedOutput(); err != nil {
		t.Fatalf("build waf: %v\n%s", err, output)
	}
}

func waitForSocket(t *testing.T, cmd *exec.Cmd, socket string) {
	t.Helper()
	t.Cleanup(func() {
		if cmd.ProcessState == nil {
			_ = cmd.Process.Kill()
			_ = cmd.Wait()
		}
	})
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if info, err := os.Stat(socket); err == nil && info.Mode()&os.ModeSocket != 0 {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("WAF did not create socket %s", socket)
}

func unixHTTPClient(socket string) *http.Client {
	return &http.Client{Timeout: 2 * time.Second, Transport: &http.Transport{DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, "unix", socket)
	}}}
}

func TestCheckConfig(t *testing.T) {
	dir := t.TempDir()
	binary, config := filepath.Join(dir, "waf"), filepath.Join(dir, "config.json")
	buildWAF(t, binary)
	if err := os.WriteFile(config, []byte(`{"socket":"waf.sock","allowlist":"allowlist.txt","sys":{"sys_max_ips":3000000},"ddos":{"ddos_observation_time":5}}`), 0600); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		list string
		ok   bool
	}{
		{"192.0.2.3\n198.51.100.0/24\n", true},
		{"192.0.2.3\nbad-ip\n", false},
	} {
		if err := os.WriteFile(filepath.Join(dir, "allowlist.txt"), []byte(tc.list), 0600); err != nil {
			t.Fatal(err)
		}
		cmd := exec.CommandContext(t.Context(), binary, "-t", config)
		cmd.Dir = dir
		if out, err := cmd.CombinedOutput(); (err == nil) != tc.ok {
			t.Fatalf("valid=%t: %v\n%s", tc.ok, err, out)
		}
		if _, err := os.Lstat(filepath.Join(dir, "waf.sock")); !os.IsNotExist(err) {
			t.Fatalf("configuration check created a socket: %v", err)
		}
	}
}

func TestConfiguredBotRules(t *testing.T) {
	dir := t.TempDir()
	binary, config := filepath.Join(dir, "waf"), filepath.Join(dir, "config.json")
	socket := filepath.Join(dir, "w.sock")
	buildWAF(t, binary)
	data := `{
  "socket": "unused.sock",
  "bot": {
   "bot_limits": true,
   "bot_retry_after": 17,
   "bot_rps_windows": [300],
   "bot_rps_limits": {"BOT":[1],"BAI":[3],"BSE":[4]},
   "bot_ua_patterns": {"BOT":"^fixture$"}
  }
 }`
	if err := os.WriteFile(config, []byte(data), 0600); err != nil {
		t.Fatal(err)
	}
	cmd := exec.CommandContext(t.Context(), binary, "-config", config, "-socket", socket)
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	waitForSocket(t, cmd, socket)
	client := unixHTTPClient(socket)
	for i, ua := range []string{"fixture", "fixture", "browser"} {
		req, err := http.NewRequest(http.MethodGet, "http://waf/check", nil)
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("X-WAF-Client-IP", "192.0.2.3")
		req.Header.Set("X-WAF-Path", "/other")
		req.Header.Set("User-Agent", ua)
		resp, err := client.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		want := []int{200, 429, 200}[i]
		if resp.StatusCode != want || (want == 429 && resp.Header.Get("Retry-After") != "17") {
			t.Fatalf("request %d: status=%d, Retry-After=%q", i, resp.StatusCode, resp.Header.Get("Retry-After"))
		}
	}
	if err := os.WriteFile(config, []byte(`{"socket":"unused.sock","bot":{"bot_ua_patterns":{"BOT":"["}}}`), 0600); err != nil {
		t.Fatal(err)
	}
	if out, err := exec.CommandContext(t.Context(), binary, "-t", config).CombinedOutput(); err == nil {
		t.Fatalf("config check accepted invalid pattern: %s", out)
	}
}
