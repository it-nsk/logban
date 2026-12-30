// Tests the stat subcommand against a local WAF Unix socket.
package tests

import (
	"context"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestStatCommand(t *testing.T) {
	dir := t.TempDir()
	binary, socket := filepath.Join(dir, "logban"), filepath.Join(dir, "s")
	build := exec.CommandContext(t.Context(), "go", "build", "-buildvcs=false", "-o", binary, "../cmd/waf")
	if output, err := build.CombinedOutput(); err != nil {
		t.Fatalf("build logban: %v\n%s", err, output)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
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
		t.Fatalf("WAF did not create its Unix socket: %v", err)
	}
	client := http.Client{Timeout: 4 * time.Second, Transport: &http.Transport{
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, "unix", socket)
		},
	}}
	defer client.CloseIdleConnections()
	from, to := time.Now().Add(-time.Minute), time.Now().Add(time.Minute)
	request := func(ip, path string, want int) {
		t.Helper()
		req, _ := http.NewRequest(http.MethodGet, "http://waf/check", nil)
		req.Header.Set("X-WAF-Client-IP", ip)
		req.Header.Set("X-WAF-Path", path)
		response, err := client.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		response.Body.Close()
		if response.StatusCode != want {
			t.Fatalf("/check returned %d, want %d", response.StatusCode, want)
		}
	}
	request("198.51.100.10", "/", http.StatusOK)
	request("", "/", http.StatusBadRequest)
	stat := exec.CommandContext(t.Context(), binary, "stat", "-socket", socket,
		"-from", from.Format(time.RFC3339Nano), "-to", to.Format(time.RFC3339Nano))
	output, err := stat.CombinedOutput()
	if err != nil {
		t.Fatalf("logban stat: %v\n%s", err, output)
	}
	for _, want := range []string{"Total 2", "400=1", "PASS=1", "198.51.100.10", "partial=true"} {
		if !strings.Contains(string(output), want) {
			t.Fatalf("stat output missing %q:\n%s", want, output)
		}
	}
}
