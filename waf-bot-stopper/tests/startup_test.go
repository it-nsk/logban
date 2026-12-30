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
	build := exec.CommandContext(t.Context(), "go", "build", "-buildvcs=false", "-o", binary, "../cmd/waf")
	if output, err := build.CombinedOutput(); err != nil {
		t.Fatalf("build waf: %v\n%s", err, output)
	}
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
