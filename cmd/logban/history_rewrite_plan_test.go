package main

import (
	"bytes"
	"context"
	"encoding/json"
	"net/netip"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/it-nsk/logban/internal/history"
	"github.com/it-nsk/logban/internal/storage"
)

func TestHistoryRewritePlanUnionsSourcesAndDoesNotReleaseWhenDisabled(t *testing.T) {
	root := t.TempDir()
	alphaPath, betaPath := filepath.Join(root, "alpha.log"), filepath.Join(root, "beta.log")
	alphaTime := time.Now().UTC().Add(-time.Minute).Format("2006-01-02T15:04:05Z07:00")
	betaTime := time.Now().UTC().Add(-2 * time.Minute).Format("2006-01-02T15:04:05Z07:00")
	if err := os.WriteFile(alphaPath, []byte(alphaTime+" 192.0.2.1 /hit\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(betaPath, []byte(betaTime+" 192.0.2.2 /hit\n"), 0600); err != nil {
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
	artifactPath := filepath.Join(root, "rewrite-plan.json")
	var savedOutput bytes.Buffer
	args := []string{"rewrite-plan", "--config", configPath, "--source-file", "alpha=" + alphaPath, "--source-file", "beta=" + betaPath, "--out", artifactPath}
	if err := historyCommand(context.Background(), args, &savedOutput); err != nil {
		t.Fatalf("save rewrite plan: %v\n%s", err, savedOutput.String())
	}
	if !strings.HasPrefix(savedOutput.String(), "Plan saved: ") {
		t.Fatalf("save output = %q", savedOutput.String())
	}
	artifactJSON, err := os.ReadFile(artifactPath)
	if err != nil {
		t.Fatal(err)
	}
	var artifact history.UniversalRewritePlanArtifact
	if err := json.Unmarshal(artifactJSON, &artifact); err != nil {
		t.Fatalf("decode plan artifact: %v", err)
	}
	if artifact.PlanID == "" || len(artifact.ConfigFingerprint) != 64 || len(artifact.SourceFingerprint) != 64 || len(artifact.CurrentLeaseFingerprint) != 64 || len(artifact.Inputs) != 2 || artifact.Plan.DesiredFirewallIPs[0] != "192.0.2.1" || len(artifact.Plan.DesiredFirewallLeases) != 2 || len(artifact.Plan.DesiredChallengeLeases) != 1 {
		t.Fatalf("artifact = %+v", artifact)
	}
	if len(artifact.Inputs[0].SHA256) != 64 || len(artifact.Inputs[1].SHA256) != 64 {
		t.Fatalf("input content hashes are missing: %+v", artifact.Inputs)
	}
	info, err := os.Stat(artifactPath)
	if err != nil || info.Mode().Perm() != 0600 {
		t.Fatalf("artifact permissions = %v err=%v", info, err)
	}
	var secondSavedOutput bytes.Buffer
	secondArtifactPath := filepath.Join(root, "rewrite-plan-repeat.json")
	secondArgs := append(append([]string(nil), args...), "--out", secondArtifactPath)
	if err := historyCommand(context.Background(), secondArgs, &secondSavedOutput); err != nil {
		t.Fatalf("repeat rewrite plan save: %v", err)
	}
	secondJSON, err := os.ReadFile(secondArtifactPath)
	if err != nil {
		t.Fatal(err)
	}
	var secondArtifact history.UniversalRewritePlanArtifact
	if err := json.Unmarshal(secondJSON, &secondArtifact); err != nil {
		t.Fatal(err)
	}
	if secondArtifact.PlanID != artifact.PlanID {
		t.Fatalf("identical inputs produced plan IDs %q and %q", artifact.PlanID, secondArtifact.PlanID)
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
	softBlocks, err := reader.ActiveSoftBlocks(context.Background(), time.Now(), 10)
	if err != nil || len(softBlocks) != 0 {
		t.Fatalf("dry run changed challenge leases: %+v err=%v", softBlocks, err)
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

func TestHistoryRewritePlanReleasesIPWithExpiredHistoricalDetection(t *testing.T) {
	root := t.TempDir()
	alphaPath, betaPath := filepath.Join(root, "alpha.log"), filepath.Join(root, "beta.log")
	if err := os.WriteFile(alphaPath, []byte("2024-01-01T00:00:02Z 192.0.2.77 /hit\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(betaPath, nil, 0600); err != nil {
		t.Fatal(err)
	}
	databasePath := filepath.Join(root, "state.sqlite")
	store, err := storage.Open(databasePath)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	if err := store.RecordBlock(context.Background(), netip.MustParseAddr("192.0.2.77"), "current", now, now.Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	if err := store.Close(); err != nil {
		t.Fatal(err)
	}
	configPath := writeRewritePlanConfigRelease(t, root, databasePath, true)
	var output bytes.Buffer
	err = historyCommand(context.Background(), []string{"rewrite-plan", "--config", configPath, "--source-file", "alpha=" + alphaPath, "--source-file", "beta=" + betaPath}, &output)
	if err != nil {
		t.Fatalf("history rewrite-plan: %v\n%s", err, output.String())
	}
	var plan history.UniversalRewritePlan
	if err := json.Unmarshal(output.Bytes(), &plan); err != nil {
		t.Fatalf("decode plan %q: %v", output.String(), err)
	}
	if !plan.Complete || !plan.ReleaseMissing || len(plan.DesiredFirewallIPs) != 0 || !reflect.DeepEqual(plan.ReleaseFirewallIPs, []string{"192.0.2.77"}) || len(plan.DesiredFirewallLeases) != 0 {
		t.Fatalf("expired historical detection remained desired: %+v", plan)
	}
	reader, err := storage.OpenReader(databasePath)
	if err != nil {
		t.Fatal(err)
	}
	defer reader.Close()
	active, err := reader.ActiveBlocks(context.Background(), time.Now(), 10)
	if err != nil || len(active) != 1 || active[0].IP != netip.MustParseAddr("192.0.2.77") {
		t.Fatalf("dry-run changed current lease: %+v err=%v", active, err)
	}
}

func TestHistoryRewritePlanOutRejectsAliasedProtectedPath(t *testing.T) {
	root := t.TempDir()
	alphaPath, betaPath := filepath.Join(root, "alpha.log"), filepath.Join(root, "beta.log")
	for _, path := range []string{alphaPath, betaPath} {
		if err := os.WriteFile(path, []byte("2024-01-01T00:00:02Z 192.0.2.1 /hit\n"), 0600); err != nil {
			t.Fatal(err)
		}
	}
	databasePath := filepath.Join(root, "state.sqlite")
	store, err := storage.Open(databasePath)
	if err != nil {
		t.Fatal(err)
	}
	if err := store.Close(); err != nil {
		t.Fatal(err)
	}
	configPath := writeRewritePlanConfig(t, root, databasePath)
	aliasDir := filepath.Join(root, "alias")
	if err := os.Symlink(root, aliasDir); err != nil {
		t.Skipf("symlink unavailable: %v", err)
	}
	aliasedOutput := filepath.Join(aliasDir, filepath.Base(configPath))
	var output bytes.Buffer
	err = historyCommand(context.Background(), []string{"rewrite-plan", "--config", configPath, "--source-file", "alpha=" + alphaPath, "--source-file", "beta=" + betaPath, "--out", aliasedOutput}, &output)
	if err == nil || (!strings.Contains(err.Error(), "must not replace") && !strings.Contains(err.Error(), "destination already exists")) {
		t.Fatalf("aliased --out error=%v output=%q", err, output.String())
	}
	if _, err := os.Stat(configPath); err != nil {
		t.Fatalf("protected config was changed: %v", err)
	}
}

func TestHistoryRewritePlanOutRefusesExistingDestinationBeforeReplay(t *testing.T) {
	root := t.TempDir()
	databasePath := filepath.Join(root, "state.sqlite")
	configPath := writeRewritePlanConfig(t, root, databasePath)
	outputPath := filepath.Join(root, "existing-plan.json")
	want := []byte("preserve me\n")
	if err := os.WriteFile(outputPath, want, 0640); err != nil {
		t.Fatal(err)
	}
	var output bytes.Buffer
	err := historyCommand(context.Background(), []string{"rewrite-plan", "--config", configPath,
		"--source-file", "alpha=" + filepath.Join(root, "missing-alpha.log"),
		"--source-file", "beta=" + filepath.Join(root, "missing-beta.log"), "--out", outputPath}, &output)
	if err == nil || !strings.Contains(err.Error(), "destination already exists") {
		t.Fatalf("existing destination error=%v output=%q", err, output.String())
	}
	got, err := os.ReadFile(outputPath)
	if err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(outputPath)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != string(want) || info.Mode().Perm() != 0640 {
		t.Fatalf("existing destination changed: contents=%q mode=%#o", got, info.Mode().Perm())
	}
}

func TestHistoryRewritePlanOutRefusesDanglingSymlink(t *testing.T) {
	root := t.TempDir()
	databasePath := filepath.Join(root, "state.sqlite")
	configPath := writeRewritePlanConfig(t, root, databasePath)
	outputPath := filepath.Join(root, "dangling-plan-link")
	if err := os.Symlink(filepath.Join(root, "missing-target"), outputPath); err != nil {
		t.Skipf("symlink unavailable: %v", err)
	}
	var output bytes.Buffer
	err := historyCommand(context.Background(), []string{"rewrite-plan", "--config", configPath,
		"--source-file", "alpha=" + filepath.Join(root, "missing-alpha.log"),
		"--source-file", "beta=" + filepath.Join(root, "missing-beta.log"), "--out", outputPath}, &output)
	if err == nil || !strings.Contains(err.Error(), "destination already exists") {
		t.Fatalf("dangling symlink error=%v output=%q", err, output.String())
	}
	info, err := os.Lstat(outputPath)
	if err != nil || info.Mode()&os.ModeSymlink == 0 {
		t.Fatalf("existing symlink changed: info=%v err=%v", info, err)
	}
}

func writeRewritePlanConfig(t *testing.T, root, databasePath string) string {
	return writeRewritePlanConfigRelease(t, root, databasePath, false)
}

func writeRewritePlanConfigRelease(t *testing.T, root, databasePath string, releaseMissing bool) string {
	t.Helper()
	releaseValue := "false"
	if releaseMissing {
		releaseValue = "true"
	}
	lines := []string{
		"system:", "  database: " + databasePath, "  whitelist: []", "  rewrite_history: true", "  release_missing: " + releaseValue,
		"soft_block:", "  cookie_ttl: 30m", "  sites:", "    main:", "      hosts: [example.test]", "      log_sources: [beta]",
		"sources:", "  alpha:", "    type: file", "    path: " + filepath.Join(root, "configured-alpha.log"), "    events:", "      alpha-access:",
		"        match: '^(?P<timestamp>\\S+) (?P<ip>\\S+) (?P<path>\\S+)$'", "        parse:", "          timestamp:", "            type: datetime", "            format: '2006-01-02T15:04:05Z07:00'", "          ip: ip", "          fields:", "            path: string",
		"  beta:", "    type: file", "    path: " + filepath.Join(root, "configured-beta.log"), "    events:", "      beta-access:",
		"        match: '^(?P<timestamp>\\S+) (?P<ip>\\S+) (?P<path>\\S+)$'", "        parse:", "          timestamp:", "            type: datetime", "            format: '2006-01-02T15:04:05Z07:00'", "          ip: ip", "          fields:", "            path: string",
		"rules:", "  alpha-rule:", "    event: alpha.alpha-access", "    conditions:", "      - field: path", "        operator: equals", "        value: /hit", "    window: 10s", "    threshold: 1", "    group_by: [ip]", "    action: firewall",
		"  beta-rule:", "    event: beta.beta-access", "    conditions:", "      - field: path", "        operator: equals", "        value: /hit", "    window: 10s", "    threshold: 1", "    group_by: [ip]", "    action: firewall",
		"  challenge-rule:", "    event: beta.beta-access", "    conditions:", "      - field: path", "        operator: equals", "        value: /hit", "    window: 10s", "    threshold: 1", "    group_by: [ip]", "    action: challenge",
		"actions:", "  firewall:", "    type: firewall", "    backend: nftables", "  challenge:", "    type: challenge",
	}
	path := filepath.Join(root, "rewrite.yaml")
	if err := os.WriteFile(path, []byte(strings.Join(lines, "\n")+"\n"), 0600); err != nil {
		t.Fatal(err)
	}
	return path
}
