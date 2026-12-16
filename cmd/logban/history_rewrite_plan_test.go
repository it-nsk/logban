package main

import (
	"bytes"
	"context"
	"encoding/json"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/it-nsk/logban/internal/history"
	"github.com/it-nsk/logban/internal/storage"
)

func TestHistoryRewritePlanUnionsSourcesAndDoesNotReleaseWhenDisabled(t *testing.T) {
	root := t.TempDir()
	alphaPath, betaPath := filepath.Join(root, "alpha.log"), filepath.Join(root, "beta.log")
	if err := os.WriteFile(alphaPath, []byte("2024-01-01T00:00:02Z 192.0.2.1 /hit\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(betaPath, []byte("2024-01-01T00:00:01Z 192.0.2.2 /hit\n"), 0600); err != nil {
		t.Fatal(err)
	}
	databasePath := filepath.Join(root, "state.sqlite")
	store, err := storage.Open(databasePath)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	if err := store.RecordBlock(context.Background(), netip.MustParseAddr("192.0.2.1"), "existing", now, now.Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	if err := store.RecordBlock(context.Background(), netip.MustParseAddr("198.51.100.9"), "stale", now, now.Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	if err := store.Close(); err != nil {
		t.Fatal(err)
	}
	configPath := writeRewritePlanConfig(t, root, databasePath)
	var output bytes.Buffer
	err = historyCommand(context.Background(), []string{"rewrite-plan", "--config", configPath, "--source-file", "alpha=" + alphaPath, "--source-file", "beta=" + betaPath}, &output)
	if err != nil {
		t.Fatalf("history rewrite-plan: %v\n%s", err, output.String())
	}
	var plan history.UniversalRewritePlan
	if err := json.Unmarshal(output.Bytes(), &plan); err != nil {
		t.Fatalf("decode plan %q: %v", output.String(), err)
	}
	if !plan.Complete || plan.ReleaseMissing || strings.Join(plan.DesiredFirewallIPs, ",") != "192.0.2.1,192.0.2.2" || strings.Join(plan.KeepFirewallIPs, ",") != "192.0.2.1" || strings.Join(plan.AddFirewallIPs, ",") != "192.0.2.2" || len(plan.ReleaseFirewallIPs) != 0 {
		t.Fatalf("plan = %+v", plan)
	}
	reader, err := storage.OpenReader(databasePath)
	if err != nil {
		t.Fatal(err)
	}
	defer reader.Close()
	active, err := reader.ActiveBlocks(context.Background(), time.Now(), 10)
	if err != nil || len(active) != 2 {
		t.Fatalf("active after dry run=%+v err=%v", active, err)
	}
	activeIPs := []string{active[0].IP.String(), active[1].IP.String()}
	if strings.Join(activeIPs, ",") != "198.51.100.9,192.0.2.1" && strings.Join(activeIPs, ",") != "192.0.2.1,198.51.100.9" {
		t.Fatalf("dry run changed active firewall membership: %v", activeIPs)
	}
}

func TestHistoryRewritePlanMissingSourceAbortsWithoutSideEffects(t *testing.T) {
	root := t.TempDir()
	alphaPath := filepath.Join(root, "alpha.log")
	if err := os.WriteFile(alphaPath, []byte("2024-01-01T00:00:02Z 192.0.2.1 /hit\n"), 0600); err != nil {
		t.Fatal(err)
	}
	databasePath := filepath.Join(root, "state.sqlite")
	store, err := storage.Open(databasePath)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	if err := store.RecordBlock(context.Background(), netip.MustParseAddr("198.51.100.9"), "existing", now, now.Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	if err := store.Close(); err != nil {
		t.Fatal(err)
	}
	configPath := writeRewritePlanConfig(t, root, databasePath)
	var output bytes.Buffer
	err = historyCommand(context.Background(), []string{"rewrite-plan", "--config", configPath, "--source-file", "alpha=" + alphaPath}, &output)
	if err == nil || !strings.Contains(err.Error(), "cover every configured file source") {
		t.Fatalf("missing source error=%v output=%q", err, output.String())
	}
	if output.Len() != 0 {
		t.Fatalf("incomplete input unexpectedly produced a plan: %q", output.String())
	}
	reader, err := storage.OpenReader(databasePath)
	if err != nil {
		t.Fatal(err)
	}
	defer reader.Close()
	active, err := reader.ActiveBlocks(context.Background(), time.Now(), 10)
	if err != nil || len(active) != 1 || active[0].IP != netip.MustParseAddr("198.51.100.9") {
		t.Fatalf("active after aborted plan=%+v err=%v", active, err)
	}
}

func writeRewritePlanConfig(t *testing.T, root, databasePath string) string {
	t.Helper()
	lines := []string{
		"system:", "  database: " + databasePath, "  whitelist: []", "  rewrite_history: true", "  release_missing: false",
		"sources:", "  alpha:", "    type: file", "    path: " + filepath.Join(root, "configured-alpha.log"), "    events:", "      alpha-access:",
		"        match: '^(?P<timestamp>\\S+) (?P<ip>\\S+) (?P<path>\\S+)$'", "        parse:", "          timestamp:", "            type: datetime", "            format: '2006-01-02T15:04:05Z07:00'", "          ip: ip", "          fields:", "            path: string",
		"  beta:", "    type: file", "    path: " + filepath.Join(root, "configured-beta.log"), "    events:", "      beta-access:",
		"        match: '^(?P<timestamp>\\S+) (?P<ip>\\S+) (?P<path>\\S+)$'", "        parse:", "          timestamp:", "            type: datetime", "            format: '2006-01-02T15:04:05Z07:00'", "          ip: ip", "          fields:", "            path: string",
		"rules:", "  alpha-rule:", "    event: alpha.alpha-access", "    conditions:", "      - field: path", "        operator: equals", "        value: /hit", "    window: 10s", "    threshold: 1", "    group_by: [ip]", "    action: firewall",
		"  beta-rule:", "    event: beta.beta-access", "    conditions:", "      - field: path", "        operator: equals", "        value: /hit", "    window: 10s", "    threshold: 1", "    group_by: [ip]", "    action: firewall",
		"actions:", "  firewall:", "    type: firewall", "    backend: nftables",
	}
	path := filepath.Join(root, "rewrite.yaml")
	if err := os.WriteFile(path, []byte(strings.Join(lines, "\n")+"\n"), 0600); err != nil {
		t.Fatal(err)
	}
	return path
}
