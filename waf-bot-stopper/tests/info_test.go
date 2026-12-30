// Tests the config reported by a running WAF over its Unix socket.
package tests

import (
	"encoding/json"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
)

func TestInfoReadsRunningConfig(t *testing.T) {
	dir := t.TempDir()
	binary, config := filepath.Join(dir, "waf"), filepath.Join(dir, "config.json")
	socket := filepath.Join(dir, "w.sock")
	buildWAF(t, binary)
	if err := os.WriteFile(config, []byte(`{"socket":"unused.sock","nft_table":"web_filter","bot_limits":true}`), 0600); err != nil {
		t.Fatal(err)
	}
	server := exec.CommandContext(t.Context(), binary, "-config", config, "-socket", socket, "-bot-limits=false")
	if err := server.Start(); err != nil {
		t.Fatal(err)
	}
	waitForSocket(t, server, socket)
	if err := os.Remove(config); err != nil {
		t.Fatal(err)
	}

	output, err := exec.CommandContext(t.Context(), binary, "--info", "-socket", socket).CombinedOutput()
	if err != nil {
		t.Fatalf("waf --info: %v\n%s", err, output)
	}
	var got struct {
		Socket   string `json:"socket"`
		NFTTable string `json:"nft_table"`
		Bot      struct {
			Enabled *bool `json:"bot_limits"`
		} `json:"bot"`
	}
	if err := json.Unmarshal(output, &got); err != nil {
		t.Fatal(err)
	}
	if got.Socket != socket || got.NFTTable != "web_filter" || got.Bot.Enabled == nil || *got.Bot.Enabled {
		t.Fatalf("unexpected runtime config: %s", output)
	}
	resp, err := unixHTTPClient(socket).Post("http://waf/info", "text/plain", nil)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusMethodNotAllowed || resp.Header.Get("Allow") != http.MethodGet {
		t.Fatalf("POST /info returned %d, Allow=%q", resp.StatusCode, resp.Header.Get("Allow"))
	}
}
