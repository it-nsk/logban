package app

import (
	"context"
	"database/sql"
	"fmt"
	"log/slog"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/it-nsk/logban/internal/action"
	"github.com/it-nsk/logban/internal/blockmanager"
	"github.com/it-nsk/logban/internal/blockpolicy"
	"github.com/it-nsk/logban/internal/config"
	"github.com/it-nsk/logban/internal/configservice"
	"github.com/it-nsk/logban/internal/softfeed"
	"github.com/it-nsk/logban/internal/storage"
	"github.com/it-nsk/logban/internal/webcontrol"
	_ "github.com/mattn/go-sqlite3"
)

func TestRunRejectsLegacyJSONConfiguration(t *testing.T) {
	configPath := filepath.Join(t.TempDir(), "config.json")
	if err := os.WriteFile(configPath, []byte(`{"database_path":"/tmp/legacy.sqlite"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	err := Run(context.Background(), RunOptions{Config: configPath, Once: true}, slog.Default())
	if err == nil || !strings.Contains(err.Error(), "decode YAML") {
		t.Fatalf("Run accepted the legacy JSON configuration: %v", err)
	}
}

func nginxLine(timestamp time.Time, ip, path string) string {
	return fmt.Sprintf(`%s - - [%s] "GET %s HTTP/1.1" 200 123 "-" "test-agent"`, ip, timestamp.Format("02/Jan/2006:15:04:05 -0700"), path)
}

func TestRunYAMLVoidPersistsTypedDetectionAndDedupe(t *testing.T) {
	directory := t.TempDir()
	databasePath := filepath.Join(directory, "state.sqlite")
	logPath := filepath.Join(directory, "access.log")
	line := "203.0.113.1 - - [16/Dec/2026:10:00:00 +0000] \"GET / HTTP/1.1\" 200 12 \"-\" \"fixture\" \"application\"\n"
	if err := os.WriteFile(logPath, []byte(line+line), 0o600); err != nil {
		t.Fatal(err)
	}
	sample, err := os.ReadFile("../../config.yaml")
	if err != nil {
		t.Fatal(err)
	}
	document := strings.ReplaceAll(string(sample), "/var/lib/logban/db.sqlite", databasePath)
	document = strings.ReplaceAll(document, "/var/log/nginx/site_logban.log", logPath)
	document = strings.Replace(document, "    threshold: 8\n", "    threshold: 1\n", 1)
	document = strings.Replace(document, "    action: challenge_1\n", "    action: observe\n", 1)
	configPath := filepath.Join(directory, "config.yaml")
	if err := os.WriteFile(configPath, []byte(document), 0o600); err != nil {
		t.Fatal(err)
	}
	logger := slog.New(slog.NewTextHandler(os.Stderr, nil))
	if err := Run(context.Background(), RunOptions{Config: configPath, FromStart: true, Once: true}, logger); err != nil {
		t.Fatal(err)
	}
	db, err := sql.Open("sqlite3", databasePath)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	var detections, voidRows, requests, bytes int
	if err := db.QueryRow("SELECT COUNT(*) FROM detections WHERE source_id='nginx_access_log1' AND event_id='nginx_access_1' AND is_void=1").Scan(&detections); err != nil {
		t.Fatal(err)
	}
	if err := db.QueryRow("SELECT COUNT(*) FROM block_history WHERE action='void' AND history_import_id IS NULL").Scan(&voidRows); err != nil {
		t.Fatal(err)
	}
	if err := db.QueryRow("SELECT SUM(requests),SUM(response_bytes) FROM traffic_samples").Scan(&requests, &bytes); err != nil {
		t.Fatal(err)
	}
	if detections != 2 || voidRows != 1 || requests != 2 || bytes != 24 {
		t.Fatalf("YAML run detections=%d void rows=%d requests=%d bytes=%d", detections, voidRows, requests, bytes)
	}
}

func TestRunYAMLFanoutCountsSourceLineOnce(t *testing.T) {
	directory := t.TempDir()
	databasePath := filepath.Join(directory, "state.sqlite")
	logPath := filepath.Join(directory, "events.log")
	if err := os.WriteFile(logPath, []byte("2026-12-16T10:00:00Z 203.0.113.8 /login\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	lines := []string{
		"system:", "  database: " + databasePath, "  whitelist: []", "  rewrite_history: false", "  release_missing: false",
		"sources:", "  access:", "    type: file", "    path: " + logPath, "    start_position: beginning", "    events:",
		"      alpha:", `        match: '^(?P<timestamp>\S+) (?P<ip>\S+) (?P<path>\S+)$'`, "        parse:", "          timestamp: {type: datetime, format: '2006-01-02T15:04:05Z07:00'}", "          ip: ip", "          fields: {path: string}",
		"      beta:", `        match: '^(?P<timestamp>\S+) (?P<ip>\S+) (?P<path>\S+)$'`, "        parse:", "          timestamp: {type: datetime, format: '2006-01-02T15:04:05Z07:00'}", "          ip: ip", "          fields: {path: string}",
		"rules:", "  alpha-rule:", "    event: access.alpha", "    conditions: [{field: path, operator: equals, value: /login}]", "    window: 10s", "    threshold: 1", "    group_by: [ip]", "    action: observe",
		"  beta-rule:", "    event: access.beta", "    conditions: [{field: path, operator: equals, value: /login}]", "    window: 10s", "    threshold: 1", "    group_by: [ip]", "    action: observe",
		"actions:", "  observe:", "    type: void", "    dedupe_for: 1m",
	}
	configPath := filepath.Join(directory, "config.yaml")
	if err := os.WriteFile(configPath, []byte(strings.Join(lines, "\n")+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := Run(context.Background(), RunOptions{Config: configPath, Once: true}, slog.New(slog.NewTextHandler(os.Stderr, nil))); err != nil {
		t.Fatal(err)
	}
	db, err := sql.Open("sqlite3", databasePath)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	var requests, matched, detections int
	if err := db.QueryRow("SELECT SUM(requests), SUM(matched_requests) FROM traffic_samples").Scan(&requests, &matched); err != nil {
		t.Fatal(err)
	}
	if err := db.QueryRow("SELECT COUNT(*) FROM detections WHERE event_id IN ('alpha','beta')").Scan(&detections); err != nil {
		t.Fatal(err)
	}
	if requests != 1 || matched != 1 || detections != 2 {
		t.Fatalf("fan-out line requests=%d matched=%d detections=%d; want 1/1/2", requests, matched, detections)
	}
}

func TestRunYAMLJournaldOnceFailsClearlyWithoutOpeningJournal(t *testing.T) {
	databasePath := filepath.Join(t.TempDir(), "state.sqlite")
	lines := []string{
		"system:", "  database: " + databasePath, "  whitelist: []", "  rewrite_history: false", "  release_missing: false",
		"sources:", "  auth:", "    type: journald", "    journal:", "      units: [sshd.service]", "      uid: \"0\"", "      commands: [sshd]", "    events:", "      failed:", `        match: '^Failed (?P<ip>\S+) (?P<reason>\S+)$'`, "        parse:", "          ip: ip", "          fields: {reason: string}",
		"rules:", "  observe:", "    event: auth.failed", "    conditions: [{field: reason, operator: exists}]", "    window: 10s", "    threshold: 1", "    group_by: [ip]", "    action: record", "actions:", "  record:", "    type: void", "    dedupe_for: 1m",
	}
	configPath := filepath.Join(t.TempDir(), "config.yaml")
	if err := os.WriteFile(configPath, []byte(strings.Join(lines, "\n")+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	err := Run(context.Background(), RunOptions{Config: configPath, Once: true}, slog.New(slog.NewTextHandler(os.Stderr, nil)))
	if err == nil || !strings.Contains(err.Error(), "journald is a live source") {
		t.Fatalf("journald once error = %v", err)
	}
}

func TestRunYAMLPipeProcessesEventBeforeReturningEOF(t *testing.T) {
	if os.Getenv("LOGBAN_PIPE_APP_HELPER") == "1" {
		fmt.Fprintln(os.Stdout, `203.0.113.7 - - [16/Dec/2026:10:00:00 +0000] "GET / HTTP/1.1" 200 12 "-" "pipe-fixture" "application"`)
		os.Exit(0)
	}
	directory := t.TempDir()
	databasePath := filepath.Join(directory, "state.sqlite")
	executable, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv("LOGBAN_PIPE_APP_HELPER", "1")
	sample, err := os.ReadFile("../../config.yaml")
	if err != nil {
		t.Fatal(err)
	}
	document := strings.ReplaceAll(string(sample), "/var/lib/logban/db.sqlite", databasePath)
	lines := strings.Split(document, "\n")
	filtered := lines[:0]
	for _, line := range lines {
		if !strings.HasPrefix(line, "    log_format:") {
			filtered = append(filtered, line)
		}
	}
	document = strings.Join(filtered, "\n")
	document = strings.Replace(document, "    type: file\n    path: /var/log/nginx/site_logban.log", fmt.Sprintf("    type: pipe\n    command:\n      - %q\n      - %q\n      - %q", executable, "-test.run=^TestRunYAMLPipeProcessesEventBeforeReturningEOF$", "arg with spaces"), 1)
	document = strings.Replace(document, "    threshold: 8\n", "    threshold: 1\n", 1)
	document = strings.Replace(document, "    action: challenge_1\n", "    action: observe\n", 1)
	configPath := filepath.Join(directory, "config.yaml")
	if err := os.WriteFile(configPath, []byte(document), 0o600); err != nil {
		t.Fatal(err)
	}
	runErr := Run(context.Background(), RunOptions{Config: configPath, Once: true}, slog.New(slog.NewTextHandler(os.Stderr, nil)))
	if runErr == nil || !strings.Contains(runErr.Error(), "reached EOF without a checkpoint") {
		t.Fatalf("pipe run error = %v", runErr)
	}
	db, err := sql.Open("sqlite3", databasePath)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	var detections, requests int
	if err := db.QueryRow("SELECT COUNT(*) FROM detections WHERE source_id='nginx_access_log1' AND event_id='nginx_access_1' AND is_void=1").Scan(&detections); err != nil {
		t.Fatal(err)
	}
	if err := db.QueryRow("SELECT SUM(requests) FROM traffic_samples").Scan(&requests); err != nil {
		t.Fatal(err)
	}
	if detections != 1 || requests != 1 {
		t.Fatalf("pipe output detections=%d requests=%d; want 1/1", detections, requests)
	}
}

func TestRunYAMLCountsNoIPAndKeepsSecurityFieldsTyped(t *testing.T) {
	directory := t.TempDir()
	databasePath := filepath.Join(directory, "state.sqlite")
	httpPath := filepath.Join(directory, "http.log")
	sshPath := filepath.Join(directory, "ssh.log")
	noIPPath := filepath.Join(directory, "noip.log")
	for _, path := range []string{httpPath, sshPath, noIPPath} {
		if err := os.WriteFile(path, nil, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	sample, err := os.ReadFile("../../config.yaml")
	if err != nil {
		t.Fatal(err)
	}
	document := strings.ReplaceAll(string(sample), "/var/lib/logban/db.sqlite", databasePath)
	document = strings.ReplaceAll(document, "/var/log/nginx/site_logban.log", httpPath)
	document = strings.Replace(document, "    threshold: 8\n", "    threshold: 1\n", 1)
	document = strings.Replace(document, "    action: challenge_1\n", "    action: observe\n", 1)
	extraSources := fmt.Sprintf("  ssh:\n    type: file\n    path: %q\n    events:\n      failed:\n        match: '^(?P<timestamp>\\S+) (?P<ip>\\S+) (?P<user>\\S+)$'\n        parse:\n          timestamp: {type: datetime, format: '2006-01-02T15:04:05Z07:00'}\n          ip: ip\n          fields: {user: string}\n  noip:\n    type: file\n    path: %q\n    events:\n      signal:\n        match: '^(?P<timestamp>\\S+) (?P<reason>\\S+)$'\n        parse:\n          timestamp: {type: datetime, format: '2006-01-02T15:04:05Z07:00'}\n          fields: {reason: string}\n", sshPath, noIPPath)
	document = strings.Replace(document, "rules:\n", extraSources+"rules:\n", 1)
	extraRules := "  ssh-rule:\n    event: ssh.failed\n    conditions: [{field: user, operator: equals, value: root}]\n    window: 10s\n    threshold: 1\n    group_by: [ip]\n    action: observe\n  noip-rule:\n    event: noip.signal\n    conditions: [{field: reason, operator: equals, value: denied}]\n    window: 10s\n    threshold: 1\n    group_by: [ip]\n    action: observe\n"
	document = strings.Replace(document, "actions:\n", extraRules+"actions:\n", 1)
	configPath := filepath.Join(directory, "config.yaml")
	if err := os.WriteFile(configPath, []byte(document), 0o600); err != nil {
		t.Fatal(err)
	}
	base := "2026-12-16T10:00:00Z"
	if err := os.WriteFile(httpPath, []byte("203.0.113.1 - - [16/Dec/2026:10:00:00 +0000] \"GET / HTTP/1.1\" 200 12 \"-\" \"fixture\" \"application\"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(sshPath, []byte(base+" 203.0.113.2 root\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(noIPPath, []byte(base+" denied\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := Run(context.Background(), RunOptions{Config: configPath, FromStart: true, Once: true}, slog.New(slog.NewTextHandler(os.Stderr, nil))); err != nil {
		t.Fatal(err)
	}
	db, err := sql.Open("sqlite3", databasePath)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	var detections, requests, matched, bytes int
	if err := db.QueryRow("SELECT COUNT(*) FROM detections").Scan(&detections); err != nil {
		t.Fatal(err)
	}
	if err := db.QueryRow("SELECT SUM(requests),SUM(matched_requests),SUM(response_bytes) FROM traffic_samples").Scan(&requests, &matched, &bytes); err != nil {
		t.Fatal(err)
	}
	if detections != 2 || requests != 3 || matched != 3 || bytes != 12 {
		t.Fatalf("detections=%d requests=%d matched=%d bytes=%d", detections, requests, matched, bytes)
	}
	var fields string
	if err := db.QueryRow("SELECT fields_json FROM detections WHERE source_id='ssh'").Scan(&fields); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(fields, `"user"`) || strings.Contains(fields, `"method"`) || strings.Contains(fields, `"status"`) {
		t.Fatalf("security detection fields = %s", fields)
	}
}

func TestRunYAMLChallengePublishesCookieSettingsAndLease(t *testing.T) {
	directory := t.TempDir()
	databasePath := filepath.Join(directory, "challenge.sqlite")
	logPath := filepath.Join(directory, "access.log")
	if err := os.WriteFile(logPath, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	sample, err := os.ReadFile("../../config.yaml")
	if err != nil {
		t.Fatal(err)
	}
	document := strings.ReplaceAll(string(sample), "/var/lib/logban/db.sqlite", databasePath)
	document = strings.ReplaceAll(document, "/var/log/nginx/site_logban.log", logPath)
	document = strings.Replace(document, "    threshold: 8\n", "    threshold: 1\n", 1)
	configPath := filepath.Join(directory, "config.yaml")
	if err := os.WriteFile(configPath, []byte(document), 0o600); err != nil {
		t.Fatal(err)
	}
	feedPath := filepath.Join(directory, "feed.sock")
	groupID := os.Getgid()
	line := nginxLine(time.Now().UTC().Add(2*time.Second), "203.0.113.30", "/") + ` "application"` + "\n"
	if err := os.WriteFile(logPath, []byte(line), 0o600); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 1)
	go func() {
		done <- Run(ctx, RunOptions{Config: configPath, FromStart: true, SoftFeedSocketPath: feedPath, SoftFeedSocketGroupID: &groupID}, slog.New(slog.NewTextHandler(os.Stderr, nil)))
	}()
	waitForAppPath(t, feedPath)
	client := softfeed.Client{SocketPath: feedPath, State: softfeed.NewState()}
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if err := client.PollOnce(context.Background()); err == nil {
			if snapshot, ok := client.State.Current(); ok && len(snapshot.Decisions) == 1 {
				if snapshot.CookieTTL != "30m0s" || snapshot.Decisions[0].SiteID != "main" || snapshot.Decisions[0].IP != "203.0.113.30" {
					cancel()
					t.Fatalf("challenge feed snapshot = %+v", snapshot)
				}
				break
			}
		}
		time.Sleep(20 * time.Millisecond)
	}
	if snapshot, ok := client.State.Current(); !ok || len(snapshot.Decisions) != 1 {
		cancel()
		t.Fatal("challenge decision was not published")
	}
	cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("YAML 0.9 challenge run did not stop")
	}
	if _, err := os.Stat(feedPath); !os.IsNotExist(err) {
		t.Fatalf("soft-feed socket remains after graceful shutdown: %v", err)
	}

	// Disabling the last challenge must revoke the old decision, even
	// though the next run no longer needs a feed socket.
	disabled := strings.Replace(document, "    action: challenge_1\n", "    action: observe\n", 1)
	if err := os.WriteFile(configPath, []byte(disabled), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := Run(context.Background(), RunOptions{Config: configPath, Once: true, FromStart: true}, slog.Default()); err != nil {
		t.Fatal(err)
	}
	db, err := sql.Open("sqlite3", databasePath)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	var active, revoked int
	if err := db.QueryRow(`SELECT (SELECT COUNT(*) FROM soft_block_decisions),
		(SELECT COUNT(*) FROM soft_block_events WHERE event_type='revoked' AND reason='mode_disabled')`).Scan(&active, &revoked); err != nil {
		t.Fatal(err)
	}
	if active != 0 || revoked != 1 {
		t.Fatalf("after disabling challenge: active=%d revoked=%d", active, revoked)
	}
}

func TestRunYAMLRequiresSupportedSockets(t *testing.T) {
	directory := t.TempDir()
	logPath := filepath.Join(directory, "access.log")
	if err := os.WriteFile(logPath, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	sample, err := os.ReadFile("../../config.yaml")
	if err != nil {
		t.Fatal(err)
	}
	document := strings.ReplaceAll(string(sample), "/var/lib/logban/db.sqlite", filepath.Join(directory, "state.sqlite"))
	document = strings.ReplaceAll(document, "/var/log/nginx/site_logban.log", logPath)
	document = strings.Replace(document, "    action: challenge_1\n", "    action: firewall_nft\n", 1)
	configPath := filepath.Join(directory, "config.yaml")
	if err := os.WriteFile(configPath, []byte(document), 0o600); err != nil {
		t.Fatal(err)
	}
	logger := slog.New(slog.NewTextHandler(os.Stderr, nil))
	err = Run(context.Background(), RunOptions{Config: configPath, WebSocketPath: filepath.Join(directory, "web.sock")}, logger)
	if err == nil || !strings.Contains(err.Error(), "--control-socket") {
		t.Fatalf("firewall config without control socket error = %v", err)
	}
	err = Run(context.Background(), RunOptions{Config: configPath}, logger)
	if err == nil || !strings.Contains(err.Error(), "--control-socket") {
		t.Fatalf("missing YAML firewall control socket error = %v", err)
	}
}

func TestRunYAMLWebControl(t *testing.T) {
	t.Setenv("LOGBAN_AUTO_APPLY", "0")

	directory := t.TempDir()
	databasePath := filepath.Join(directory, "state.sqlite")
	logPath := filepath.Join(directory, "access.log")
	if err := os.WriteFile(logPath, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	sample, err := os.ReadFile("../../config.yaml")
	if err != nil {
		t.Fatal(err)
	}
	document := strings.ReplaceAll(string(sample), "/var/lib/logban/db.sqlite", databasePath)
	document = strings.ReplaceAll(document, "/var/log/nginx/site_logban.log", logPath)
	document = strings.Replace(document, "    action: challenge_1\n", "    action: observe\n", 1)
	configPath := filepath.Join(directory, "config.yaml")
	if err := os.WriteFile(configPath, []byte(document), 0o600); err != nil {
		t.Fatal(err)
	}
	webPath := filepath.Join(directory, "web.sock")
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	logger := slog.New(slog.NewTextHandler(os.Stderr, nil))
	go func() { done <- Run(ctx, RunOptions{Config: configPath, WebSocketPath: webPath}, logger) }()
	client := webcontrol.NewClient(webPath)
	deadline := time.Now().Add(5 * time.Second)
	var previewErr error
	var preview configservice.YAMLPreview
	for time.Now().Before(deadline) {
		preview, previewErr = client.ConfigPreview(context.Background())
		if previewErr == nil {
			if preview.Format != "yaml09" || len(preview.Rules) == 0 {
				t.Fatalf("unexpected config preview: %+v", preview)
			}
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if previewErr != nil {
		cancel()
		<-done
		t.Fatalf("YAML config preview socket unavailable: %v", previewErr)
	}
	if _, err := storage.AcquireDatabaseRuntimeLock(databasePath); err == nil {
		t.Fatal("database runtime lock was available while app.Run was active")
	}
	threshold := 9
	updated, err := client.SaveYAMLRule(context.Background(), "site-soft", configservice.YAMLRuleUpdate{
		Revision: preview.Revision,
		Patch:    configservice.YAMLRulePatch{Threshold: &threshold},
	})
	if err != nil || updated.Revision == preview.Revision {
		t.Fatalf("YAML rule update through preview socket: revision %q err=%v", updated.Revision, err)
	}
	yamlDocument, err := client.ReadYAMLDocument(context.Background())
	if err != nil || yamlDocument.Revision != updated.Revision {
		t.Fatalf("read YAML document through socket: %+v err=%v", yamlDocument, err)
	}
	yamlSaved, err := client.SaveYAMLDocument(context.Background(), configservice.YAMLDocumentUpdate{
		Revision: yamlDocument.Revision, Content: yamlDocument.Content + "\n# saved through panel YAML editor\n#" + strings.Repeat("x", 140<<10) + "\n",
	})
	if err != nil || yamlSaved.Revision == yamlDocument.Revision {
		t.Fatalf("save YAML document through socket: %+v err=%v", yamlSaved, err)
	}
	state, err := client.Config(ctx)
	if err != nil || state.Config.Revision != yamlSaved.Revision || len(state.Config.Rules) != 1 || state.Config.Rules[0].Threshold != threshold || state.RestartRequired == nil || !*state.RestartRequired {
		t.Fatalf("config after save = %+v, err=%v", state, err)
	}
	if _, err := client.Dashboard(ctx, time.Now().Add(-time.Hour), time.Now(), 0, 100); err != nil {
		t.Fatal(err)
	}
	if _, err := client.SoftBlocks(ctx, 100); err != nil {
		t.Fatal(err)
	}
	if err := client.ReconcileBlocks(ctx); err == nil {
		t.Fatal("unexpected firewall without enabled backend")
	}
	cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("stop YAML run: %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("YAML run did not stop")
	}
	lock, err := storage.AcquireDatabaseRuntimeLock(databasePath)
	if err != nil {
		t.Fatalf("database runtime lock was not released after Run: %v", err)
	}
	if err := lock.Close(); err != nil {
		t.Fatal(err)
	}
}

func TestRunYAMLFirewallUsesConfiguredBackendPortsAndRepeatTTL(t *testing.T) {
	directory := t.TempDir()
	databasePath := filepath.Join(directory, "firewall.sqlite")
	logPath := filepath.Join(directory, "access.log")
	base := time.Now().UTC().Truncate(time.Second).Add(2 * time.Second)
	lines := []string{
		nginxLine(base, "203.0.113.40", "/") + ` "application"`,
		nginxLine(base.Add(time.Second), "203.0.113.40", "/") + ` "application"`,
	}
	if err := os.WriteFile(logPath, []byte(strings.Join(lines, "\n")+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	sample, err := os.ReadFile("../../config.yaml")
	if err != nil {
		t.Fatal(err)
	}
	document := strings.ReplaceAll(string(sample), "/var/lib/logban/db.sqlite", databasePath)
	document = strings.ReplaceAll(document, "/var/log/nginx/site_logban.log", logPath)
	document = strings.Replace(document, "  release_missing: false\n", "  release_missing: false\n  block_tcp_ports: [443, 80]\n", 1)
	document = strings.Replace(document, "    threshold: 8\n", "    threshold: 1\n", 1)
	document = strings.Replace(document, "    action: challenge_1\n", "    action: firewall_iptables\n    block_duration: 1s\n    repeat_block_multiplier: 2\n    repeat_block_max_duration: 2s\n", 1)
	configPath := filepath.Join(directory, "config.yaml")
	if err := os.WriteFile(configPath, []byte(document), 0o600); err != nil {
		t.Fatal(err)
	}
	ipTables := &yaml09TestBackend{sleepFirst: 1100 * time.Millisecond}
	nfTables := &yaml09TestBackend{}
	nftFactories, iptablesFactories := 0, 0
	factory := universalBackendFactory{
		nftables: func(ports []uint16) action.Action {
			nftFactories++
			nfTables.ports = append([]uint16(nil), ports...)
			return nfTables
		},
		iptables: func(ports []uint16) action.Action {
			iptablesFactories++
			ipTables.ports = append([]uint16(nil), ports...)
			return ipTables
		},
	}
	err = runYAMLWithBackendFactory(context.Background(), RunOptions{
		Config: configPath, ControlSocketPath: filepath.Join(directory, "control.sock"), FromStart: true, Once: true,
	}, slog.New(slog.NewTextHandler(os.Stderr, nil)), []byte(document), factory)
	if err != nil {
		t.Fatal(err)
	}
	if nftFactories != 0 || iptablesFactories != 1 {
		t.Fatalf("backend factories nftables=%d iptables=%d", nftFactories, iptablesFactories)
	}
	if len(ipTables.ports) != 2 || ipTables.ports[0] != 80 || ipTables.ports[1] != 443 {
		t.Fatalf("iptables ports = %v, want sorted [80 443]", ipTables.ports)
	}
	ipTables.mu.Lock()
	requests := append([]action.BlockRequest(nil), ipTables.requests...)
	started := append([]time.Time(nil), ipTables.appliedAt...)
	ipTables.mu.Unlock()
	if len(requests) != 2 {
		t.Fatalf("iptables apply requests = %d, want 2", len(requests))
	}
	firstTTL := requests[0].ExpiresAt.Sub(started[0])
	secondTTL := requests[1].ExpiresAt.Sub(started[1])
	if firstTTL <= 0 || firstTTL > time.Second+20*time.Millisecond {
		t.Fatalf("first block TTL = %s, want 1s", firstTTL)
	}
	if secondTTL < 1900*time.Millisecond || secondTTL > 2*time.Second+20*time.Millisecond {
		t.Fatalf("escalated block TTL = %s, want 2s", secondTTL)
	}
	if requests[0].IP != netip.MustParseAddr("203.0.113.40") || requests[1].IP != requests[0].IP {
		t.Fatalf("firewall requests = %+v", requests)
	}
}

func TestRunYAMLPermanentFirewallUsesNftablesLease(t *testing.T) {
	directory := t.TempDir()
	databasePath := filepath.Join(directory, "permanent.sqlite")
	logPath := filepath.Join(directory, "access.log")
	line := nginxLine(time.Now().UTC().Truncate(time.Second).Add(2*time.Second), "203.0.113.41", "/") + ` "application"` + "\n"
	if err := os.WriteFile(logPath, []byte(line), 0o600); err != nil {
		t.Fatal(err)
	}
	sample, err := os.ReadFile("../../config.yaml")
	if err != nil {
		t.Fatal(err)
	}
	document := strings.ReplaceAll(string(sample), "/var/lib/logban/db.sqlite", databasePath)
	document = strings.ReplaceAll(document, "/var/log/nginx/site_logban.log", logPath)
	document = strings.Replace(document, "    threshold: 8\n", "    threshold: 1\n", 1)
	document = strings.Replace(document, "    action: challenge_1\n", "    action: firewall_nft\n    block_duration: permanent\n", 1)
	configPath := filepath.Join(directory, "config.yaml")
	if err := os.WriteFile(configPath, []byte(document), 0o600); err != nil {
		t.Fatal(err)
	}
	nftables := &yaml09TestBackend{}
	nftFactories, iptablesFactories := 0, 0
	factory := universalBackendFactory{
		nftables: func([]uint16) action.Action { nftFactories++; return nftables },
		iptables: func([]uint16) action.Action { iptablesFactories++; return &yaml09TestBackend{} },
	}
	err = runYAMLWithBackendFactory(context.Background(), RunOptions{
		Config: configPath, ControlSocketPath: filepath.Join(directory, "control.sock"), FromStart: true, Once: true,
	}, slog.New(slog.NewTextHandler(os.Stderr, nil)), []byte(document), factory)
	if err != nil {
		t.Fatal(err)
	}
	if nftFactories != 1 || iptablesFactories != 0 || len(nftables.requests) != 1 {
		t.Fatalf("permanent backend factory nftables=%d iptables=%d requests=%d", nftFactories, iptablesFactories, len(nftables.requests))
	}
	if year := nftables.requests[0].ExpiresAt.Year(); year != 9999 {
		t.Fatalf("permanent firewall expiry year = %d, want 9999", year)
	}
}

func TestYAMLManualBlockRoutesToPreferredFirewallBackend(t *testing.T) {
	// Put iptables first by sorted rule ID, while ensuring manual operations
	// still follow the legacy preference for nftables when it is configured.
	cfg := config.Config{
		Rules: map[string]config.YAMLRule{
			"a-iptables": {Action: "iptables-action"},
			"z-nftables": {Action: "nft-action"},
		},
		Actions: map[string]config.YAMLAction{
			"iptables-action": {Type: "firewall", Backend: "iptables"},
			"nft-action":      {Type: "firewall", Backend: "nftables"},
		},
	}
	var factoryOrder []string
	ipTables := &yaml09TestBackend{}
	nftables := &yaml09TestBackend{}
	blockAction, _ := buildEventFirewallAction(cfg, universalBackendFactory{
		nftables: func([]uint16) action.Action {
			factoryOrder = append(factoryOrder, "nftables")
			return nftables
		},
		iptables: func([]uint16) action.Action {
			factoryOrder = append(factoryOrder, "iptables")
			return ipTables
		},
	})
	if got := strings.Join(factoryOrder, ","); got != "iptables,nftables" {
		t.Fatalf("backend factory order = %q, want deterministic iptables,nftables", got)
	}
	router, ok := blockAction.(action.Router)
	if !ok || router.ByBackend["nftables"] != nftables || router.ByBackend["iptables"] != ipTables || router.BackendByRule["z-nftables"] != "nftables" || router.BackendByRule["a-iptables"] != "iptables" || router.BackendByRule["manual"] != "nftables" {
		t.Fatalf("router backend index was not populated: %#v", blockAction)
	}
	store, err := storage.Open(filepath.Join(t.TempDir(), "manual.sqlite"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = store.Close() })
	policy, err := blockpolicy.New(time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	manager, err := blockmanager.New(policy, time.Minute, blockAction, store)
	if err != nil {
		t.Fatal(err)
	}
	result := manager.ManualBlock(context.Background(), netip.MustParseAddr("203.0.113.42"), "manual", time.Now().Add(time.Minute))
	if result.Status != action.StatusApplied {
		t.Fatalf("manual block status = %s, error=%v", result.Status, result.Err)
	}
	if len(nftables.requests) != 1 || len(ipTables.requests) != 0 {
		t.Fatalf("manual backend calls: nftables=%d iptables=%d, want nftables=1 iptables=0", len(nftables.requests), len(ipTables.requests))
	}
}

type yaml09TestBackend struct {
	mu         sync.Mutex
	ports      []uint16
	requests   []action.BlockRequest
	appliedAt  []time.Time
	sleepFirst time.Duration
}

func (backend *yaml09TestBackend) Apply(_ context.Context, request action.BlockRequest) action.Result {
	backend.mu.Lock()
	backend.requests = append(backend.requests, request)
	backend.appliedAt = append(backend.appliedAt, time.Now())
	first := len(backend.requests) == 1
	backend.mu.Unlock()
	if first && backend.sleepFirst > 0 {
		time.Sleep(backend.sleepFirst)
	}
	return action.Result{Status: action.StatusApplied, IP: request.IP, ExpiresAt: request.ExpiresAt}
}

func (backend *yaml09TestBackend) Remove(_ context.Context, ip netip.Addr) action.Result {
	return action.Result{Status: action.StatusAlreadyAbsent, IP: ip}
}

func (backend *yaml09TestBackend) ReadManagedBlocks(context.Context) ([]action.ManagedBlock, error) {
	return nil, nil
}

var _ action.ManagedBlockReader = (*yaml09TestBackend)(nil)

func waitForAppPath(t *testing.T, path string) {
	t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if _, err := os.Stat(path); err == nil {
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatalf("socket %s did not start", path)
}
