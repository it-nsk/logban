package blockmanager

import (
	"context"
	"net/netip"
	"path/filepath"
	"testing"
	"time"

	"github.com/it-nsk/logban/internal/action"
	"github.com/it-nsk/logban/internal/blockpolicy"
	"github.com/it-nsk/logban/internal/engine"
	"github.com/it-nsk/logban/internal/storage"
)

func TestV08GoldenActionDurationDuplicateAndHistory(t *testing.T) {
	backend := &testAction{}
	path := filepath.Join(t.TempDir(), "v08-golden.sqlite")
	store, err := storage.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	policy, err := blockpolicy.New(time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	manager, err := New(policy, time.Minute, backend, store)
	if err != nil {
		t.Fatal(err)
	}
	manager.SetRuleDurations(map[string]time.Duration{"login": 2 * time.Minute}, nil)
	manager.SetRuleActions(map[string]string{"login": "iptables"})
	ctx := context.Background()
	base := time.Date(2026, 12, 16, 10, 6, 0, 0, time.UTC)
	ip := netip.MustParseAddr("198.51.100.60")
	detection := engine.LegacyDetection{RuleID: "login", GroupField: engine.GroupByIP, GroupValue: ip.String()}

	first, err := manager.Process(ctx, detection, base)
	if err != nil {
		t.Fatal(err)
	}
	if first.Status != action.StatusApplied || !first.ExpiresAt.Equal(base.Add(2*time.Minute)) {
		t.Fatalf("first action = %+v, want applied lease ending at %s", first, base.Add(2*time.Minute))
	}
	repeated, err := manager.Process(ctx, detection, base.Add(30*time.Second))
	if err != nil {
		t.Fatal(err)
	}
	if repeated.Status != action.StatusAlreadyActive || len(backend.apply) != 1 {
		t.Fatalf("repeated detection = %+v, applies=%d; want duplicate without extension", repeated, len(backend.apply))
	}
	leases, err := store.UnexpiredBlocks(ctx, base.Add(30*time.Second))
	if err != nil {
		t.Fatal(err)
	}
	if len(leases) != 1 || !leases[0].ExpiresAt.Equal(base.Add(2*time.Minute)) {
		t.Fatalf("lease after duplicate = %+v", leases)
	}

	if err := manager.Cleanup(ctx, base.Add(2*time.Minute)); err != nil {
		t.Fatal(err)
	}
	afterExpiry, err := manager.Process(ctx, detection, base.Add(2*time.Minute))
	if err != nil {
		t.Fatal(err)
	}
	if afterExpiry.Status != action.StatusApplied || !afterExpiry.ExpiresAt.Equal(base.Add(4*time.Minute)) || len(backend.apply) != 2 {
		t.Fatalf("post-expiry action = %+v applies=%d", afterExpiry, len(backend.apply))
	}

	reader, err := storage.OpenReader(path)
	if err != nil {
		t.Fatal(err)
	}
	defer reader.Close()
	dashboard, err := reader.Dashboard(ctx, base.Add(-time.Minute), base.Add(6*time.Minute), 0, 100)
	if err != nil {
		t.Fatal(err)
	}
	if len(dashboard.Blocks) != 2 {
		t.Fatalf("history rows = %+v, want one row per applied lease", dashboard.Blocks)
	}
	for _, block := range dashboard.Blocks {
		if block.Rule != "login" || block.Action != "iptables" || block.IP != ip.String() {
			t.Errorf("history row = %+v", block)
		}
	}
}
