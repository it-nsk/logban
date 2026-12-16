package history

import (
	"net/netip"
	"os"
	"path/filepath"
	"reflect"
	"testing"
	"time"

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
		{IP: ip1, RuleID: "old-a", ExpiresAt: time.Now().Add(time.Hour)},
		{IP: ip3, RuleID: "old-captcha", ExpiresAt: time.Now().Add(time.Hour)},
	}
	plan, err := PlanUniversalRewrite(detections, current, true, true)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(plan.DesiredFirewallIPs, []string{"192.0.2.1", "192.0.2.2"}) ||
		!reflect.DeepEqual(plan.KeepFirewallIPs, []string{"192.0.2.1"}) ||
		!reflect.DeepEqual(plan.AddFirewallIPs, []string{"192.0.2.2"}) ||
		!reflect.DeepEqual(plan.ReleaseFirewallIPs, []string{"192.0.2.3"}) {
		t.Fatalf("unexpected firewall plan: %+v", plan)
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
