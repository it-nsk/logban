package history

import (
	"bytes"
	"encoding/json"
	"net/netip"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/it-nsk/logban/internal/config"
	"github.com/it-nsk/logban/internal/engine"
	"github.com/it-nsk/logban/internal/storage"
)

func TestPlanUniversalRewriteUnionsFirewallRulesAndIgnoresOtherActions(t *testing.T) {
	ip1 := netip.MustParseAddr("192.0.2.1")
	ip2 := netip.MustParseAddr("192.0.2.2")
	ip3 := netip.MustParseAddr("192.0.2.3")
	detections := []engine.UniversalDetection{
		{RuleID: "fw-a", ActionType: "firewall", GroupIP: ip1},
		{RuleID: "fw-b", ActionType: "firewall", GroupIP: ip1},
		{RuleID: "fw-b", ActionType: "firewall", GroupIP: ip2},
		{RuleID: "void", ActionType: "void", GroupIP: ip3},
		{RuleID: "captcha", ActionType: "challenge", GroupIP: ip3},
	}
	current := []storage.BlockRow{
		{IP: ip1, RuleID: "old-a", Origin: "detected", ExpiresAt: time.Now().Add(time.Hour)},
		{IP: ip3, RuleID: "old-captcha", Origin: "detected", ExpiresAt: time.Now().Add(time.Hour)},
	}
	plan, err := PlanUniversalRewrite(detections, current, true, true)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(plan.DesiredFirewallIPs, []string{"192.0.2.1", "192.0.2.2"}) ||
		!reflect.DeepEqual(plan.KeepFirewallIPs, []string{"192.0.2.1"}) ||
		!reflect.DeepEqual(plan.AddFirewallIPs, []string{"192.0.2.2"}) ||
		!reflect.DeepEqual(plan.ReleaseFirewallIPs, []string{"192.0.2.3"}) ||
		!reflect.DeepEqual(plan.PreserveFirewallIPs, []string{}) {
		t.Fatalf("unexpected firewall plan: %+v", plan)
	}
}

func TestPlanUniversalRewriteLeasesExactChangesAndPreservation(t *testing.T) {
	base := time.Date(2026, 12, 16, 12, 0, 0, 123456789, time.UTC)
	ip := func(s string) netip.Addr { return netip.MustParseAddr(s) }
	row := func(addr, rule, origin string, start, end time.Time) storage.BlockRow {
		return storage.BlockRow{IP: ip(addr), RuleID: rule, Origin: origin, StartedAt: start, ExpiresAt: end}
	}
	desired := []HistoricalFirewallLease{
		{IP: ip("192.0.2.1"), RuleID: "same", ActionID: "fw", Backend: "nftables", StartedAt: base, ExpiresAt: base.Add(time.Hour)},
		{IP: ip("192.0.2.2"), RuleID: "duration", ActionID: "fw", Backend: "nftables", StartedAt: base, ExpiresAt: base.Add(2 * time.Hour)},
		{IP: ip("192.0.2.3"), RuleID: "new-rule", ActionID: "fw", Backend: "iptables", StartedAt: base, ExpiresAt: base.Add(time.Hour)},
		{IP: ip("192.0.2.4"), RuleID: "new-backend", ActionID: "fw", Backend: "iptables", StartedAt: base, ExpiresAt: base.Add(time.Hour)},
		{IP: ip("192.0.2.5"), RuleID: "added", ActionID: "fw", Backend: "nftables", StartedAt: base, ExpiresAt: base.Add(time.Hour)},
	}
	current := []storage.BlockRow{
		row("192.0.2.1", "same", "detected", base.Add(400*time.Microsecond), base.Add(time.Hour+400*time.Microsecond)),
		row("192.0.2.2", "duration", "detected", base, base.Add(time.Hour)),
		row("192.0.2.3", "old-rule", "detected", base, base.Add(time.Hour)),
		row("192.0.2.4", "old-backend", "detected", base, base.Add(time.Hour)),
		row("192.0.2.6", "gone", "detected", base, base.Add(time.Hour)),
		row("192.0.2.7", "manual", "manual", base, base.Add(time.Hour)),
		row("192.0.2.8", "external", "external", base, base.Add(time.Hour)),
		row("192.0.2.9", "unknown", "legacy-origin", base, base.Add(time.Hour)),
	}
	backends := map[string]string{"same": "nftables", "duration": "nftables", "old-rule": "nftables", "new-rule": "iptables", "old-backend": "nftables", "new-backend": "iptables", "gone": "nftables", "manual": "nftables", "external": "nftables", "unknown": "nftables", "added": "nftables"}
	plan, err := PlanUniversalRewriteLeases(desired, current, backends, true, true)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(plan.KeepFirewallIPs, []string{"192.0.2.1"}) {
		t.Fatalf("keep=%v", plan.KeepFirewallIPs)
	}
	if !reflect.DeepEqual(plan.AddFirewallIPs, []string{"192.0.2.5"}) {
		t.Fatalf("add=%v", plan.AddFirewallIPs)
	}
	if !reflect.DeepEqual(plan.ReleaseFirewallIPs, []string{"192.0.2.6"}) {
		t.Fatalf("release=%v", plan.ReleaseFirewallIPs)
	}
	if !reflect.DeepEqual(plan.PreserveFirewallIPs, []string{"192.0.2.7", "192.0.2.8", "192.0.2.9"}) {
		t.Fatalf("preserve=%v", plan.PreserveFirewallIPs)
	}
	if len(plan.LeaseChanges) != 5 || !reflect.DeepEqual(plan.ReplaceFirewallIPs, []string{"192.0.2.2", "192.0.2.3", "192.0.2.4"}) {
		t.Fatalf("changes=%+v", plan.LeaseChanges)
	}
	if plan.LeaseChanges[0].Kind != "replace" || plan.LeaseChanges[0].Old.IP.String() != "192.0.2.2" || plan.LeaseChanges[1].Old.RuleID != "old-rule" || plan.LeaseChanges[2].Old.Backend != "nftables" || plan.LeaseChanges[3].Kind != "add" {
		t.Fatalf("changes not deterministic/exact: %+v", plan.LeaseChanges)
	}
}

func TestPlanUniversalRewriteLeasesRejectsConflictsAndUnknownBackend(t *testing.T) {
	base := time.Date(2026, 12, 16, 12, 0, 0, 0, time.UTC)
	ip := netip.MustParseAddr("192.0.2.1")
	a := HistoricalFirewallLease{IP: ip, RuleID: "r1", Backend: "nftables", StartedAt: base, ExpiresAt: base.Add(time.Hour)}
	b := a
	b.RuleID = "r2"
	if _, err := PlanUniversalRewriteLeases([]HistoricalFirewallLease{a, b}, nil, nil, true, true); err == nil {
		t.Fatal("conflicting desired leases accepted")
	}
	if _, err := PlanUniversalRewriteLeases([]HistoricalFirewallLease{a}, []storage.BlockRow{{IP: ip, RuleID: "removed-rule", Origin: "detected", StartedAt: base, ExpiresAt: base.Add(time.Hour)}}, nil, true, true); err == nil {
		t.Fatal("unknown old backend accepted")
	}
}

func TestPlanUniversalRewriteLeasesPreservesNonDetectedOwnershipAndRejectsBackendMismatch(t *testing.T) {
	base := time.Date(2026, 12, 16, 12, 0, 0, 0, time.UTC)
	ip := netip.MustParseAddr("192.0.2.77")
	desired := HistoricalFirewallLease{IP: ip, RuleID: "new-rule", ActionID: "fw", Backend: "iptables", StartedAt: base, ExpiresAt: base.Add(time.Hour)}
	current := []storage.BlockRow{{IP: ip, RuleID: "manual-rule", Origin: "manual", StartedAt: base, ExpiresAt: base.Add(time.Hour)}}
	plan, err := PlanUniversalRewriteLeases([]HistoricalFirewallLease{desired}, current, map[string]string{"new-rule": "iptables", "manual-rule": "nftables"}, true, true)
	if err != nil {
		t.Fatal(err)
	}
	if len(plan.LeaseChanges) != 0 || !reflect.DeepEqual(plan.PreserveFirewallIPs, []string{ip.String()}) {
		t.Fatalf("non-detected ownership changed: %+v", plan)
	}
	if _, err := PlanUniversalRewriteLeases([]HistoricalFirewallLease{desired}, nil, map[string]string{"new-rule": "nftables"}, true, true); err == nil {
		t.Fatal("desired backend mismatch accepted")
	}
}

func TestPlanUniversalRewritePreservesNonDetectedRowsAndSortsResults(t *testing.T) {
	now := time.Now().UTC()
	current := []storage.BlockRow{
		{IP: netip.MustParseAddr("192.0.2.4"), RuleID: "manual", Origin: "manual", StartedAt: now, ExpiresAt: now.Add(time.Hour)},
		{IP: netip.MustParseAddr("192.0.2.3"), RuleID: "external", Origin: "external", StartedAt: now, ExpiresAt: now.Add(time.Hour)},
		{IP: netip.MustParseAddr("192.0.2.2"), RuleID: "unknown", Origin: "operator-import", StartedAt: now, ExpiresAt: now.Add(time.Hour)},
		{IP: netip.MustParseAddr("192.0.2.1"), RuleID: "detected", Origin: "detected", StartedAt: now, ExpiresAt: now.Add(time.Hour)},
	}
	before := append([]storage.BlockRow(nil), current...)
	plan, err := PlanUniversalRewrite(nil, current, true, true)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(plan.ReleaseFirewallIPs, []string{"192.0.2.1"}) || !reflect.DeepEqual(plan.PreserveFirewallIPs, []string{"192.0.2.2", "192.0.2.3", "192.0.2.4"}) {
		t.Fatalf("unexpected release/preserve plan: release=%v preserve=%v", plan.ReleaseFirewallIPs, plan.PreserveFirewallIPs)
	}
	if !reflect.DeepEqual(current, before) {
		t.Fatalf("planner mutated current lease input: before=%+v after=%+v", before, current)
	}
}

func TestProjectUniversalHistoricalLeasesUsesEventTimeAndSeparateScopes(t *testing.T) {
	now := time.Date(2026, 12, 16, 12, 0, 0, 0, time.UTC)
	old := now.Add(-2 * time.Hour)
	ip := netip.MustParseAddr("192.0.2.10")
	config09 := config.YAML09Config{SoftBlock: &config.YAML09SoftBlock{Sites: map[string]config.YAML09Site{
		"main": {LogSources: []string{"web"}},
	}}}
	detections := []engine.UniversalDetection{
		{RuleID: "old", Action: "fw-old", ActionType: "firewall", ActionBackend: "nftables", SourceID: "web", GroupIP: ip, EventTimestamp: old, BlockDuration: time.Hour},
		{RuleID: "expired-only", Action: "fw-old", ActionType: "firewall", ActionBackend: "nftables", SourceID: "web", GroupIP: netip.MustParseAddr("192.0.2.11"), EventTimestamp: old, BlockDuration: time.Hour},
		{RuleID: "first", Action: "fw-first", ActionType: "firewall", ActionBackend: "nftables", SourceID: "web", GroupIP: ip, EventTimestamp: now.Add(-30 * time.Minute), BlockDuration: 2 * time.Hour},
		{RuleID: "second", Action: "fw-second", ActionType: "firewall", ActionBackend: "iptables", SourceID: "other", GroupIP: ip, EventTimestamp: now.Add(-20 * time.Minute), BlockDuration: 4 * time.Hour},
		{RuleID: "challenge-rule", Action: "challenge", ActionType: "challenge", SourceID: "web", GroupIP: ip, EventTimestamp: now.Add(-10 * time.Minute), BlockDuration: 30 * time.Minute},
		{RuleID: "challenge-rule", Action: "challenge", ActionType: "challenge", SourceID: "web", GroupIP: ip, EventTimestamp: now.Add(-5 * time.Minute), BlockDuration: 2 * time.Hour},
		{RuleID: "void-rule", Action: "observe", ActionType: "void", SourceID: "web", GroupIP: ip, EventTimestamp: now.Add(-4 * time.Minute)},
		{RuleID: "bad", ActionType: "firewall", GroupIP: netip.Addr{}, EventTimestamp: now.Add(-time.Minute), BlockDuration: time.Hour},
		{RuleID: "zoned", ActionType: "firewall", GroupIP: netip.MustParseAddr("fe80::1%eth0"), EventTimestamp: now, BlockDuration: time.Hour},
	}
	projection, err := ProjectUniversalHistoricalLeases(detections, config09, now)
	if err != nil {
		t.Fatal(err)
	}
	if len(projection.Firewall) != 1 {
		t.Fatalf("firewall projection = %+v", projection.Firewall)
	}
	firewall := projection.Firewall[0]
	wantStarted := now.Add(-30 * time.Minute)
	if firewall.IP != ip || firewall.RuleID != "first" || firewall.Backend != "nftables" || !firewall.StartedAt.Equal(wantStarted) || !firewall.ExpiresAt.Equal(wantStarted.Add(2*time.Hour)) {
		t.Fatalf("firewall lease did not preserve first-active/event-time policy: %+v", firewall)
	}
	if len(projection.Challenges) != 1 {
		t.Fatalf("challenge projection = %+v", projection.Challenges)
	}
	challenge := projection.Challenges[0]
	if challenge.SiteID != "main" || challenge.RuleID != "challenge-rule" || challenge.SourceID != "web" || challenge.IP != ip || !challenge.CreatedAt.Equal(now.Add(-10*time.Minute)) || !challenge.ExpiresAt.Equal(now.Add(20*time.Minute)) {
		t.Fatalf("challenge scope/expiry = %+v", challenge)
	}
}

func TestProjectUniversalHistoricalLeasesPermanentAndProgressivePolicy(t *testing.T) {
	now := time.Date(2026, 12, 16, 12, 0, 0, 0, time.UTC)
	permanent := engine.UniversalDetection{RuleID: "permanent", ActionType: "firewall", ActionBackend: "nftables", GroupIP: netip.MustParseAddr("192.0.2.1"), EventTimestamp: now.Add(-time.Minute), BlockPermanent: true}
	projection, err := ProjectUniversalHistoricalLeases([]engine.UniversalDetection{permanent}, config.YAML09Config{}, now)
	if err != nil {
		t.Fatal(err)
	}
	wantPermanent := time.Date(9999, time.December, 31, 23, 59, 59, 0, time.UTC)
	if len(projection.Firewall) != 1 || !projection.Firewall[0].ExpiresAt.Equal(wantPermanent) {
		t.Fatalf("permanent projection = %+v", projection.Firewall)
	}
	base := now.Add(-10 * time.Minute)
	progressive := func(at time.Time, ip string) engine.UniversalDetection {
		return engine.UniversalDetection{RuleID: "repeat", ActionType: "firewall", ActionBackend: "nftables", GroupIP: netip.MustParseAddr(ip), EventTimestamp: at, BlockDuration: time.Minute, RepeatBlockMultiplier: 2, RepeatBlockMaxDuration: 5 * time.Minute}
	}
	intermediateDetections := []engine.UniversalDetection{
		progressive(base, "192.0.2.2"),
		progressive(base.Add(90*time.Second), "192.0.2.2"), // Prior lease expired; strike history still escalates.
	}
	intermediate, err := ProjectUniversalHistoricalLeases(intermediateDetections, config.YAML09Config{}, base.Add(2*time.Minute))
	if err != nil || len(intermediate.Firewall) != 1 || intermediate.Firewall[0].ExpiresAt.Sub(intermediate.Firewall[0].StartedAt) != 2*time.Minute {
		t.Fatalf("second strike projection = %+v, err=%v", intermediate.Firewall, err)
	}
	cappedDetections := []engine.UniversalDetection{
		progressive(base, "192.0.2.2"),
		progressive(base.Add(90*time.Second), "192.0.2.2"),
		progressive(base.Add(4*time.Minute), "192.0.2.2"),
		progressive(base.Add(9*time.Minute), "192.0.2.2"),
		progressive(base.Add(9*time.Minute), "192.0.2.3"),
	}
	capped, err := ProjectUniversalHistoricalLeases(cappedDetections, config.YAML09Config{}, base.Add(9*time.Minute+30*time.Second))
	if err != nil || len(capped.Firewall) != 2 || capped.Firewall[0].ExpiresAt.Sub(capped.Firewall[0].StartedAt) != 5*time.Minute {
		t.Fatalf("capped projection = %+v, err=%v", capped.Firewall, err)
	}
	resetDetections := []engine.UniversalDetection{progressive(base, "192.0.2.2"), progressive(base.Add(7*24*time.Hour+90*time.Second), "192.0.2.2")}
	reset, err := ProjectUniversalHistoricalLeases(resetDetections, config.YAML09Config{}, base.Add(7*24*time.Hour+2*time.Minute))
	if err != nil || len(reset.Firewall) != 1 || reset.Firewall[0].ExpiresAt.Sub(reset.Firewall[0].StartedAt) != time.Minute {
		t.Fatalf("seven-day escalation reset projection = %+v, err=%v", reset.Firewall, err)
	}
}

func TestProjectUniversalHistoricalChallengeUsesDatabaseKeyAndSourceAttribution(t *testing.T) {
	now := time.Date(2026, 12, 16, 12, 0, 0, 0, time.UTC)
	ip := netip.MustParseAddr("192.0.2.55")
	cfg := config.YAML09Config{SoftBlock: &config.YAML09SoftBlock{Sites: map[string]config.YAML09Site{
		"main": {LogSources: []string{"web", "journal"}},
	}}}
	first := engine.UniversalDetection{RuleID: "challenge-rule", ActionType: "challenge", SourceID: "web", GroupIP: ip, EventTimestamp: now.Add(-10 * time.Minute), BlockDuration: 30 * time.Minute}
	conflict := engine.UniversalDetection{RuleID: "challenge-rule", ActionType: "challenge", SourceID: "journal", GroupIP: ip, EventTimestamp: now.Add(-5 * time.Minute), BlockDuration: time.Hour}
	if _, err := ProjectUniversalHistoricalLeases([]engine.UniversalDetection{first, conflict}, cfg, now); err == nil || !strings.Contains(err.Error(), "conflicting source IDs") {
		t.Fatalf("active key source conflict error = %v", err)
	}
	first.BlockDuration = time.Minute
	projection, err := ProjectUniversalHistoricalLeases([]engine.UniversalDetection{first, conflict}, cfg, now)
	if err != nil {
		t.Fatal(err)
	}
	if len(projection.Challenges) != 1 || projection.Challenges[0].SourceID != "journal" || !projection.Challenges[0].CreatedAt.Equal(conflict.EventTimestamp) {
		t.Fatalf("expired challenge key was not replaced: %+v", projection.Challenges)
	}
}

func TestWriteUniversalRewritePlanArtifactNeverReplacesExistingPath(t *testing.T) {
	path := filepath.Join(t.TempDir(), "existing-plan.json")
	want := []byte("keep this file unchanged\n")
	if err := os.WriteFile(path, want, 0640); err != nil {
		t.Fatal(err)
	}
	artifact := UniversalRewritePlanArtifact{Version: universalRewritePlanVersion, PlanID: "test-plan-id"}
	if err := WriteUniversalRewritePlanArtifact(path, artifact); err == nil {
		t.Fatal("existing destination was replaced")
	}
	got, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != string(want) || info.Mode().Perm() != 0640 {
		t.Fatalf("existing destination changed: contents=%q mode=%#o", got, info.Mode().Perm())
	}
}

func TestPlanUniversalRewriteNeverReleasesFromIncompleteOrDisabledSnapshot(t *testing.T) {
	current := []storage.BlockRow{{IP: netip.MustParseAddr("192.0.2.9")}}
	for _, test := range []struct {
		name           string
		complete       bool
		releaseMissing bool
	}{
		{name: "incomplete", complete: false, releaseMissing: true},
		{name: "release disabled", complete: true, releaseMissing: false},
	} {
		t.Run(test.name, func(t *testing.T) {
			plan, err := PlanUniversalRewrite(nil, current, test.complete, test.releaseMissing)
			if err != nil {
				t.Fatal(err)
			}
			if len(plan.ReleaseFirewallIPs) != 0 {
				t.Fatalf("unsafe release plan: %+v", plan)
			}
			if !reflect.DeepEqual(plan.PreserveFirewallIPs, []string{"192.0.2.9"}) {
				t.Fatalf("current IP was not reported as preserved: %+v", plan)
			}
		})
	}
}

func TestPlanUniversalRewriteRejectsInvalidFirewallIPWithoutRelease(t *testing.T) {
	current := []storage.BlockRow{{IP: netip.MustParseAddr("192.0.2.9")}}
	plan, err := PlanUniversalRewrite([]engine.UniversalDetection{{RuleID: "bad", ActionType: "firewall"}}, current, true, true)
	if err == nil {
		t.Fatal("invalid firewall detection accepted")
	}
	if len(plan.ReleaseFirewallIPs) != 0 {
		t.Fatalf("error plan includes releases: %+v", plan)
	}
}

func TestUniversalRewritePlanIDTracksSemanticStateNotAsOfTime(t *testing.T) {
	cfg := config.YAML09Config{System: config.YAML09System{Database: "/var/lib/logban/db.sqlite"}}
	now := time.Date(2026, 12, 16, 12, 0, 0, 0, time.UTC)
	snapshot := UniversalSnapshotResult{Complete: true, Files: 1, Lines: 1, Parsed: 1, Detections: 1, Inputs: []UniversalSnapshotFile{{SourceID: "web", Path: "/var/log/access.log", Size: 12, SHA256: strings.Repeat("a", 64)}}}
	ip := netip.MustParseAddr("192.0.2.10")
	current := []storage.BlockRow{{IP: ip, RuleID: "existing", StartedAt: now.Add(-time.Hour), ExpiresAt: now.Add(time.Hour), Origin: "detected"}}
	plan := UniversalRewritePlan{Complete: true, ReleaseMissing: true, DesiredFirewallIPs: []string{"192.0.2.10"}, KeepFirewallIPs: []string{"192.0.2.10"}, DesiredFirewallLeases: []HistoricalFirewallLease{{IP: ip, RuleID: "rule-a", Backend: "nftables", StartedAt: now, ExpiresAt: now.Add(time.Hour)}}}
	plan.AsOf = now
	first, err := NewUniversalRewritePlanArtifact(cfg, snapshot, current, plan)
	if err != nil {
		t.Fatal(err)
	}
	plan.AsOf = now.Add(time.Minute)
	second, err := NewUniversalRewritePlanArtifact(cfg, snapshot, current, plan)
	if err != nil {
		t.Fatal(err)
	}
	if first.PlanID != second.PlanID || !second.Plan.AsOf.Equal(now.Add(time.Minute)) {
		t.Fatalf("as_of changed semantic ID or was not preserved: first=%+v second=%+v", first, second)
	}
	changedPlan := plan
	changedPlan.DesiredFirewallLeases = append([]HistoricalFirewallLease(nil), plan.DesiredFirewallLeases...)
	changedPlan.DesiredFirewallLeases[0].ExpiresAt = now.Add(2 * time.Hour)
	changedProjection, err := NewUniversalRewritePlanArtifact(cfg, snapshot, current, changedPlan)
	if err != nil {
		t.Fatal(err)
	}
	if changedProjection.PlanID == first.PlanID {
		t.Fatal("changed desired lease projection did not change plan ID")
	}
	changedCurrent := append([]storage.BlockRow(nil), current...)
	changedCurrent[0].ExpiresAt = now.Add(2 * time.Hour)
	changedLeaseState, err := NewUniversalRewritePlanArtifact(cfg, snapshot, changedCurrent, plan)
	if err != nil {
		t.Fatal(err)
	}
	if changedLeaseState.PlanID == first.PlanID {
		t.Fatal("changed current lease state did not change plan ID")
	}
}

func TestReadUniversalRewritePlanArtifactRejectsTamperingAndInvalidJSON(t *testing.T) {
	artifact := validRewriteArtifact(t)
	path := filepath.Join(t.TempDir(), "plan.json")
	if err := WriteUniversalRewritePlanArtifact(path, artifact); err != nil {
		t.Fatal(err)
	}
	if got, err := ReadUniversalRewritePlanArtifact(path); err != nil || got.PlanID != artifact.PlanID {
		t.Fatalf("read valid artifact: id=%q err=%v", got.PlanID, err)
	}

	tampered := artifact
	tampered.Plan.AddFirewallIPs = []string{"192.0.2.99"}
	data, err := json.Marshal(tampered)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, data, 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := ReadUniversalRewritePlanArtifact(path); err == nil || !strings.Contains(err.Error(), "contents do not match plan ID") {
		t.Fatalf("tampered artifact error = %v", err)
	}

	for _, test := range []struct {
		name string
		data []byte
	}{
		{name: "unknown field", data: append(append([]byte(nil), mustJSON(t, artifact)...), []byte(" ")...)},
		{name: "trailing value", data: append(mustJSON(t, artifact), []byte(" {}")...)},
		{name: "malformed", data: []byte("{not-json")},
	} {
		t.Run(test.name, func(t *testing.T) {
			contents := test.data
			if test.name == "unknown field" {
				contents = bytes.Replace(contents, []byte("{\"version\":"), []byte("{\"unknown\":true,\"version\":"), 1)
			}
			if err := os.WriteFile(path, contents, 0600); err != nil {
				t.Fatal(err)
			}
			if _, err := ReadUniversalRewritePlanArtifact(path); err == nil {
				t.Fatal("invalid artifact accepted")
			}
		})
	}
}

func TestReadUniversalRewritePlanArtifactRejectsOldVersion(t *testing.T) {
	artifact := validRewriteArtifact(t)
	artifact.Version = "universal-rewrite-plan-v1"
	path := filepath.Join(t.TempDir(), "old-plan.json")
	data, err := json.Marshal(artifact)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, data, 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := ReadUniversalRewritePlanArtifact(path); err == nil || !strings.Contains(err.Error(), "unsupported rewrite plan artifact version") {
		t.Fatalf("old artifact version error = %v", err)
	}
}

func TestReadUniversalRewritePlanArtifactRejectsOversizeAndSymlink(t *testing.T) {
	root := t.TempDir()
	oversized := filepath.Join(root, "oversized.json")
	file, err := os.Create(oversized)
	if err != nil {
		t.Fatal(err)
	}
	if err := file.Truncate(maxUniversalRewritePlanArtifactBytes + 1); err != nil {
		t.Fatal(err)
	}
	if err := file.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := ReadUniversalRewritePlanArtifact(oversized); err == nil || !strings.Contains(err.Error(), "exceeds") {
		t.Fatalf("oversized artifact error = %v", err)
	}

	validPath := filepath.Join(root, "valid.json")
	if err := WriteUniversalRewritePlanArtifact(validPath, validRewriteArtifact(t)); err != nil {
		t.Fatal(err)
	}
	linkPath := filepath.Join(root, "link.json")
	if err := os.Symlink(validPath, linkPath); err != nil {
		t.Skipf("symlink unavailable: %v", err)
	}
	if _, err := ReadUniversalRewritePlanArtifact(linkPath); err == nil || !strings.Contains(err.Error(), "regular non-symlink") {
		t.Fatalf("symlink artifact error = %v", err)
	}
}

func TestWriteUniversalRewritePlanArtifactRejectsOversizeWithoutPublishing(t *testing.T) {
	root := t.TempDir()
	path := filepath.Join(root, "oversized-plan.json")
	now := time.Date(2026, 12, 16, 12, 0, 0, 0, time.UTC)
	artifact, err := NewUniversalRewritePlanArtifact(
		config.YAML09Config{}, UniversalSnapshotResult{Complete: true}, nil,
		UniversalRewritePlan{Complete: true, AsOf: now, DesiredFirewallIPs: []string{strings.Repeat("x", maxUniversalRewritePlanArtifactBytes+1)}},
	)
	if err != nil {
		t.Fatal(err)
	}
	if err := WriteUniversalRewritePlanArtifact(path, artifact); err == nil || !strings.Contains(err.Error(), "exceeds") {
		t.Fatalf("oversized write error = %v", err)
	}
	if _, err := os.Lstat(path); !os.IsNotExist(err) {
		t.Fatalf("oversized artifact was published: %v", err)
	}
}

func validRewriteArtifact(t *testing.T) UniversalRewritePlanArtifact {
	t.Helper()
	now := time.Date(2026, 12, 16, 12, 0, 0, 0, time.UTC)
	cfg := config.YAML09Config{System: config.YAML09System{Database: "/var/lib/logban/db.sqlite"}}
	snapshot := UniversalSnapshotResult{Complete: true, Files: 1, Lines: 1, Parsed: 1, Inputs: []UniversalSnapshotFile{{SourceID: "web", Path: "/var/log/access.log", Size: 1, SHA256: strings.Repeat("a", 64)}}}
	plan := UniversalRewritePlan{Complete: true, AsOf: now}
	artifact, err := NewUniversalRewritePlanArtifact(cfg, snapshot, nil, plan)
	if err != nil {
		t.Fatal(err)
	}
	return artifact
}

func mustJSON(t *testing.T, value any) []byte {
	t.Helper()
	data, err := json.Marshal(value)
	if err != nil {
		t.Fatal(err)
	}
	return data
}
