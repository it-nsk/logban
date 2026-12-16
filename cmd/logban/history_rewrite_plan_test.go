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

	"github.com/it-nsk/logban/internal/action"
	"github.com/it-nsk/logban/internal/config"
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
	if !plan.Complete || plan.ReleaseMissing || strings.Join(plan.DesiredFirewallIPs, ",") != "192.0.2.1,192.0.2.2" || len(plan.KeepFirewallIPs) != 0 || strings.Join(plan.ReplaceFirewallIPs, ",") != "192.0.2.1" || strings.Join(plan.AddFirewallIPs, ",") != "192.0.2.2" || len(plan.ReleaseFirewallIPs) != 0 {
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

func TestHistoryRewritePlanVerifyFreshArtifactIsReadOnly(t *testing.T) {
	fixture := newRewritePlanFixture(t)
	artifactPath, artifact := fixture.saveArtifact(t)
	args := fixture.args("--verify-plan", artifactPath, "--confirm-plan", artifact.PlanID)
	var output bytes.Buffer
	if err := historyCommand(context.Background(), args, &output); err != nil {
		t.Fatalf("verify fresh plan: %v\n%s", err, output.String())
	}
	if !strings.Contains(output.String(), "Plan is current: "+artifact.PlanID) {
		t.Fatalf("verify output = %q", output.String())
	}
	fixture.assertDatabaseUnchanged(t, 1)
}

func TestHistoryRewritePlanVerifyPreservesExistingChallengeLeaseAndAudit(t *testing.T) {
	fixture := newRewritePlanFixture(t)
	store, err := storage.Open(fixture.databasePath)
	if err != nil {
		t.Fatal(err)
	}
	lease := storage.SoftBlockLease{
		SiteID: "main", RuleID: "existing-challenge", SourceID: "beta",
		IP: netip.MustParseAddr("203.0.113.77"), CreatedAt: time.Now().UTC().Add(-time.Minute),
		ExpiresAt: time.Now().UTC().Add(time.Hour),
	}
	if err := store.CreateSoftBlockLease(context.Background(), lease); err != nil {
		store.Close()
		t.Fatal(err)
	}
	beforeDecisions, err := store.SoftBlockDecisions(context.Background())
	if err != nil {
		store.Close()
		t.Fatal(err)
	}
	beforeEvents, err := store.SoftBlockEvents(context.Background(), 10)
	if err != nil {
		store.Close()
		t.Fatal(err)
	}
	if err := store.Close(); err != nil {
		t.Fatal(err)
	}
	artifactPath, artifact := fixture.saveArtifact(t)
	var output bytes.Buffer
	if err := historyCommand(context.Background(), fixture.args("--verify-plan", artifactPath, "--confirm-plan", artifact.PlanID), &output); err != nil {
		t.Fatalf("verify plan with existing challenge: %v\n%s", err, output.String())
	}
	reader, err := storage.OpenReader(fixture.databasePath)
	if err != nil {
		t.Fatal(err)
	}
	defer reader.Close()
	afterDecisions, err := reader.ActiveSoftBlocks(context.Background(), time.Now().UTC(), 10)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(afterDecisions, beforeDecisions) || len(afterDecisions) != 1 || afterDecisions[0].SiteID != lease.SiteID || afterDecisions[0].RuleID != lease.RuleID || afterDecisions[0].SourceID != lease.SourceID || afterDecisions[0].IP != lease.IP {
		t.Fatalf("challenge lease changed during verify: before=%+v after=%+v", beforeDecisions, afterDecisions)
	}
	store, err = storage.Open(fixture.databasePath)
	if err != nil {
		t.Fatal(err)
	}
	afterEvents, err := store.SoftBlockEvents(context.Background(), 10)
	if err != nil {
		store.Close()
		t.Fatal(err)
	}
	if err := store.Close(); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(afterEvents, beforeEvents) || len(afterEvents) != 1 {
		t.Fatalf("challenge audit events changed during verify: before=%+v after=%+v", beforeEvents, afterEvents)
	}
}

func TestHistoryRewritePlanVerifyRejectsChangedInputs(t *testing.T) {
	for _, test := range []struct {
		name   string
		change func(*testing.T, *rewritePlanFixture)
	}{
		{name: "config", change: func(t *testing.T, fixture *rewritePlanFixture) {
			data, err := os.ReadFile(fixture.configPath)
			if err != nil {
				t.Fatal(err)
			}
			changed := bytes.Replace(data, []byte("release_missing: false"), []byte("release_missing: true"), 1)
			if bytes.Equal(changed, data) {
				t.Fatal("config fixture did not contain release_missing=false")
			}
			if err := os.WriteFile(fixture.configPath, changed, 0600); err != nil {
				t.Fatal(err)
			}
		}},
		{name: "source bytes", change: func(t *testing.T, fixture *rewritePlanFixture) {
			if err := os.WriteFile(fixture.alphaPath, []byte(fixture.alphaLine+"\n"+fixture.alphaLine+"\n"), 0600); err != nil {
				t.Fatal(err)
			}
		}},
		{name: "current firewall lease", change: func(t *testing.T, fixture *rewritePlanFixture) {
			store, err := storage.Open(fixture.databasePath)
			if err != nil {
				t.Fatal(err)
			}
			now := time.Now().UTC()
			if err := store.RecordBlock(context.Background(), netip.MustParseAddr("198.51.100.77"), "changed", now, now.Add(time.Hour)); err != nil {
				store.Close()
				t.Fatal(err)
			}
			if err := store.Close(); err != nil {
				t.Fatal(err)
			}
		}},
	} {
		t.Run(test.name, func(t *testing.T) {
			fixture := newRewritePlanFixture(t)
			artifactPath, artifact := fixture.saveArtifact(t)
			test.change(t, fixture)
			var output bytes.Buffer
			err := historyCommand(context.Background(), fixture.args("--verify-plan", artifactPath, "--confirm-plan", artifact.PlanID), &output)
			if err == nil || !strings.Contains(err.Error(), "stale") {
				t.Fatalf("changed %s error=%v output=%q", test.name, err, output.String())
			}
			if output.Len() != 0 {
				t.Fatalf("stale verify unexpectedly wrote output: %q", output.String())
			}
			wantRows := 1
			if test.name == "current firewall lease" {
				wantRows = 2
			}
			fixture.assertDatabaseUnchanged(t, wantRows)
		})
	}
}

func TestHistoryRewritePlanVerifyRejectsInvalidInvocationAndWrongConfirmation(t *testing.T) {
	fixture := newRewritePlanFixture(t)
	artifactPath, artifact := fixture.saveArtifact(t)
	for _, args := range [][]string{
		fixture.args("--verify-plan", artifactPath),
		fixture.args("--verify-plan", artifactPath, "--confirm-plan", artifact.PlanID, "--out", filepath.Join(fixture.root, "other.json")),
		fixture.args("--verify-plan", artifactPath, "--confirm-plan", strings.Repeat("0", 64)),
	} {
		var output bytes.Buffer
		err := historyCommand(context.Background(), args, &output)
		if err == nil || output.Len() != 0 {
			t.Fatalf("invalid verify invocation args=%v err=%v output=%q", args, err, output.String())
		}
	}
}

type rewritePlanFixture struct {
	root, databasePath, configPath, alphaPath, betaPath string
	alphaLine                                           string
}

func newRewritePlanFixture(t *testing.T) *rewritePlanFixture {
	t.Helper()
	root := t.TempDir()
	databasePath := filepath.Join(root, "state.sqlite")
	store, err := storage.Open(databasePath)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	if err := store.RecordBlock(context.Background(), netip.MustParseAddr("198.51.100.9"), "existing", now, now.Add(time.Hour)); err != nil {
		store.Close()
		t.Fatal(err)
	}
	if err := store.Close(); err != nil {
		t.Fatal(err)
	}
	alphaTime := now.Add(-time.Minute).Format("2006-01-02T15:04:05Z07:00")
	betaTime := now.Add(-2 * time.Minute).Format("2006-01-02T15:04:05Z07:00")
	alphaPath, betaPath := filepath.Join(root, "alpha.log"), filepath.Join(root, "beta.log")
	alphaLine := alphaTime + " 192.0.2.1 /hit"
	if err := os.WriteFile(alphaPath, []byte(alphaLine+"\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(betaPath, []byte(betaTime+" 192.0.2.2 /hit\n"), 0600); err != nil {
		t.Fatal(err)
	}
	return &rewritePlanFixture{root: root, databasePath: databasePath, configPath: writeRewritePlanConfig(t, root, databasePath), alphaPath: alphaPath, betaPath: betaPath, alphaLine: alphaLine}
}

func (fixture *rewritePlanFixture) args(extra ...string) []string {
	args := []string{"rewrite-plan", "--config", fixture.configPath, "--source-file", "alpha=" + fixture.alphaPath, "--source-file", "beta=" + fixture.betaPath}
	return append(args, extra...)
}

func (fixture *rewritePlanFixture) saveArtifact(t *testing.T) (string, history.UniversalRewritePlanArtifact) {
	t.Helper()
	path := filepath.Join(fixture.root, "rewrite-plan.json")
	var output bytes.Buffer
	if err := historyCommand(context.Background(), fixture.args("--out", path), &output); err != nil {
		t.Fatalf("save artifact: %v\n%s", err, output.String())
	}
	artifact, err := history.ReadUniversalRewritePlanArtifact(path)
	if err != nil {
		t.Fatal(err)
	}
	return path, artifact
}

func (fixture *rewritePlanFixture) assertDatabaseUnchanged(t *testing.T, wantRows int) {
	t.Helper()
	reader, err := storage.OpenReader(fixture.databasePath)
	if err != nil {
		t.Fatal(err)
	}
	defer reader.Close()
	active, err := reader.ActiveBlocks(context.Background(), time.Now(), 10)
	if err != nil || len(active) != wantRows {
		t.Fatalf("active after verify=%+v err=%v want=%d", active, err, wantRows)
	}
	softBlocks, err := reader.ActiveSoftBlocks(context.Background(), time.Now(), 10)
	if err != nil || len(softBlocks) != 0 {
		t.Fatalf("challenge leases after verify=%+v err=%v", softBlocks, err)
	}
}

type rewriteApplyFakeBackend struct {
	applied []action.BlockRequest
	removed []netip.Addr
}

func (b *rewriteApplyFakeBackend) Apply(_ context.Context, r action.BlockRequest) action.Result {
	b.applied = append(b.applied, r)
	return action.Result{Status: action.StatusApplied, IP: r.IP, ExpiresAt: r.ExpiresAt}
}
func (b *rewriteApplyFakeBackend) Remove(_ context.Context, ip netip.Addr) action.Result {
	b.removed = append(b.removed, ip)
	return action.Result{Status: action.StatusRemoved, IP: ip}
}
func (b *rewriteApplyFakeBackend) ReadManagedBlocks(context.Context) ([]action.ManagedBlock, error) {
	return nil, nil
}

func TestHistoryRewriteApplyRejectsWrongConfirmationAndStalePlanBeforeActions(t *testing.T) {
	fixture := newRewritePlanFixture(t)
	path, artifact := fixture.saveArtifact(t)
	backend := &rewriteApplyFakeBackend{}
	old := rewriteApplyRouterFactory
	defer func() { rewriteApplyRouterFactory = old }()
	rewriteApplyRouterFactory = func(config.YAML09Config) (action.Action, error) {
		return action.Router{ByRule: map[string]action.Action{"alpha-rule": backend, "beta-rule": backend}, ByBackend: map[string]action.Action{"nftables": backend}, BackendByRule: map[string]string{"alpha-rule": "nftables", "beta-rule": "nftables"}}, nil
	}
	args := []string{"rewrite-apply", "--config", fixture.configPath, "--source-file", "alpha=" + fixture.alphaPath, "--source-file", "beta=" + fixture.betaPath, "--plan", path, "--confirm-plan", artifact.PlanID}
	wrong := append([]string(nil), args...)
	wrong[len(wrong)-1] = strings.Repeat("0", 64)
	if err := historyCommand(context.Background(), wrong, &bytes.Buffer{}); err == nil {
		t.Fatal("wrong confirmation accepted")
	}
	if len(backend.applied)+len(backend.removed) != 0 {
		t.Fatal("wrong confirmation invoked backend")
	}
	if err := os.WriteFile(fixture.alphaPath, []byte(fixture.alphaLine+" changed\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := historyCommand(context.Background(), args, &bytes.Buffer{}); err == nil {
		t.Fatal("stale plan accepted")
	}
	if len(backend.applied)+len(backend.removed) != 0 {
		t.Fatal("stale plan invoked backend")
	}
}

func TestHistoryRewriteApplyFreshPlanUsesFakeBackend(t *testing.T) {
	fixture := newRewritePlanFixture(t)
	path, artifact := fixture.saveArtifact(t)
	backend := &rewriteApplyFakeBackend{}
	old := rewriteApplyRouterFactory
	defer func() { rewriteApplyRouterFactory = old }()
	rewriteApplyRouterFactory = func(config.YAML09Config) (action.Action, error) {
		return action.Router{ByRule: map[string]action.Action{"alpha-rule": backend, "beta-rule": backend}, ByBackend: map[string]action.Action{"nftables": backend}, BackendByRule: map[string]string{"alpha-rule": "nftables", "beta-rule": "nftables"}}, nil
	}
	args := []string{"rewrite-apply", "--config", fixture.configPath, "--source-file", "alpha=" + fixture.alphaPath, "--source-file", "beta=" + fixture.betaPath, "--plan", path, "--confirm-plan", artifact.PlanID}
	var out bytes.Buffer
	if err := historyCommand(context.Background(), args, &out); err != nil {
		t.Fatalf("apply: %v output=%s", err, out.String())
	}
	if len(backend.applied) != 2 || len(backend.removed) != 0 {
		t.Fatalf("backend apply=%+v remove=%v", backend.applied, backend.removed)
	}
}

func TestHistoryRewriteApplyRejectsDisabledAndLockedDatabaseBeforeActions(t *testing.T) {
	fixture := newRewritePlanFixture(t)
	planPath, artifact := fixture.saveArtifact(t)
	backend := &rewriteApplyFakeBackend{}
	old := rewriteApplyRouterFactory
	defer func() { rewriteApplyRouterFactory = old }()
	rewriteApplyRouterFactory = func(config.YAML09Config) (action.Action, error) {
		return action.Router{ByRule: map[string]action.Action{"alpha-rule": backend, "beta-rule": backend}, ByBackend: map[string]action.Action{"nftables": backend}, BackendByRule: map[string]string{"alpha-rule": "nftables", "beta-rule": "nftables"}}, nil
	}
	args := []string{"rewrite-apply", "--config", fixture.configPath, "--source-file", "alpha=" + fixture.alphaPath, "--source-file", "beta=" + fixture.betaPath, "--plan", planPath, "--confirm-plan", artifact.PlanID}
	configBytes, err := os.ReadFile(fixture.configPath)
	if err != nil {
		t.Fatal(err)
	}
	disabled := strings.Replace(string(configBytes), "rewrite_history: true", "rewrite_history: false", 1)
	disabledPath := filepath.Join(fixture.root, "disabled.yaml")
	if err := os.WriteFile(disabledPath, []byte(disabled), 0600); err != nil {
		t.Fatal(err)
	}
	disabledArgs := append([]string(nil), args...)
	disabledArgs[2] = disabledPath
	if err := historyCommand(context.Background(), disabledArgs, &bytes.Buffer{}); err == nil {
		t.Fatal("rewrite_history=false accepted")
	}
	lock, err := storage.AcquireDatabaseRuntimeLock(fixture.databasePath)
	if err != nil {
		t.Fatal(err)
	}
	if err := historyCommand(context.Background(), args, &bytes.Buffer{}); err == nil {
		t.Fatal("apply accepted while DB locked")
	}
	if err := lock.Close(); err != nil {
		t.Fatal(err)
	}
	if len(backend.applied)+len(backend.removed) != 0 {
		t.Fatalf("blocked apply reached backend: apply=%v remove=%v", backend.applied, backend.removed)
	}
}

func TestHistoryRewriteApplyRejectsChangedConfigBeforeActions(t *testing.T) {
	fixture := newRewritePlanFixture(t)
	planPath, artifact := fixture.saveArtifact(t)
	backend := &rewriteApplyFakeBackend{}
	old := rewriteApplyRouterFactory
	defer func() { rewriteApplyRouterFactory = old }()
	rewriteApplyRouterFactory = func(config.YAML09Config) (action.Action, error) {
		return action.Router{ByRule: map[string]action.Action{"alpha-rule": backend, "beta-rule": backend}, ByBackend: map[string]action.Action{"nftables": backend}, BackendByRule: map[string]string{"alpha-rule": "nftables", "beta-rule": "nftables"}}, nil
	}
	b, err := os.ReadFile(fixture.configPath)
	if err != nil {
		t.Fatal(err)
	}
	changed := strings.Replace(string(b), "threshold: 1", "threshold: 2", 1)
	if changed == string(b) {
		t.Fatal("fixture config threshold not found")
	}
	if err := os.WriteFile(fixture.configPath, []byte(changed), 0600); err != nil {
		t.Fatal(err)
	}
	args := []string{"rewrite-apply", "--config", fixture.configPath, "--source-file", "alpha=" + fixture.alphaPath, "--source-file", "beta=" + fixture.betaPath, "--plan", planPath, "--confirm-plan", artifact.PlanID}
	if err := historyCommand(context.Background(), args, &bytes.Buffer{}); err == nil {
		t.Fatal("changed config accepted")
	}
	if len(backend.applied)+len(backend.removed) != 0 {
		t.Fatal("changed config reached backend")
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
		"  existing:", "    event: alpha.alpha-access", "    conditions:", "      - field: path", "        operator: equals", "        value: /never", "    window: 10s", "    threshold: 1", "    group_by: [ip]", "    action: firewall",
		"  current:", "    event: alpha.alpha-access", "    conditions:", "      - field: path", "        operator: equals", "        value: /never", "    window: 10s", "    threshold: 1", "    group_by: [ip]", "    action: firewall",
		"  stale:", "    event: alpha.alpha-access", "    conditions:", "      - field: path", "        operator: equals", "        value: /never", "    window: 10s", "    threshold: 1", "    group_by: [ip]", "    action: firewall",
		"  changed:", "    event: alpha.alpha-access", "    conditions:", "      - field: path", "        operator: equals", "        value: /never", "    window: 10s", "    threshold: 1", "    group_by: [ip]", "    action: firewall",
		"  challenge-rule:", "    event: beta.beta-access", "    conditions:", "      - field: path", "        operator: equals", "        value: /hit", "    window: 10s", "    threshold: 1", "    group_by: [ip]", "    action: challenge",
		"actions:", "  firewall:", "    type: firewall", "    backend: nftables", "  challenge:", "    type: challenge",
	}
	path := filepath.Join(root, "rewrite.yaml")
	if err := os.WriteFile(path, []byte(strings.Join(lines, "\n")+"\n"), 0600); err != nil {
		t.Fatal(err)
	}
	return path
}
