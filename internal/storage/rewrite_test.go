package storage

import (
	"context"
	"net/netip"
	"path/filepath"
	"reflect"
	"testing"
	"time"
)

func TestApplyFirewallLeaseRewriteAddsReplacesAndReleasesAtomically(t *testing.T) {
	store, err := Open(filepath.Join(t.TempDir(), "rewrite.sqlite"))
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	ctx := context.Background()
	now := time.Now().UTC().Truncate(time.Millisecond)
	detectedIP := netip.MustParseAddr("192.0.2.1")
	replaceIP := netip.MustParseAddr("192.0.2.2")
	manualIP := netip.MustParseAddr("192.0.2.3")
	if err := store.RecordBlock(ctx, detectedIP, "release-rule", now.Add(-time.Minute), now.Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	if err := store.RecordBlock(ctx, replaceIP, "old-rule", now.Add(-time.Minute), now.Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	staleIP := netip.MustParseAddr("192.0.2.4")
	if err := store.RecordBlock(ctx, staleIP, "expired-rule", now.Add(-2*time.Hour), now.Add(-time.Hour)); err != nil {
		t.Fatal(err)
	}
	if err := store.RecordBlockWithAction(ctx, manualIP, "manual-rule", "manual", now.Add(-time.Minute), now.Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	current, err := store.UnexpiredBlocks(ctx, now)
	if err != nil {
		t.Fatal(err)
	}
	replacement := FirewallLeaseReplacement{
		Old: FirewallLeaseTarget{IP: replaceIP, RuleID: "old-rule", ActionID: "old-action", Backend: "nftables", StartedAt: now.Add(-time.Minute), ExpiresAt: now.Add(time.Hour)},
		New: FirewallLeaseTarget{IP: replaceIP, RuleID: "new-rule", ActionID: "new-action", Backend: "iptables", StartedAt: now, ExpiresAt: now.Add(2 * time.Hour)},
	}
	change := FirewallLeaseRewrite{
		AsOf: now, ExpectedCurrent: current,
		Add:     []FirewallLeaseTarget{{IP: staleIP, RuleID: "add-rule", ActionID: "add-action", Backend: "nftables", StartedAt: now, ExpiresAt: now.Add(3 * time.Hour)}},
		Replace: []FirewallLeaseReplacement{replacement},
		Release: []FirewallLeaseTarget{{IP: detectedIP, RuleID: "release-rule", ActionID: "release-action", Backend: "nftables", StartedAt: now.Add(-time.Minute), ExpiresAt: now.Add(time.Hour)}},
	}
	if err := store.ApplyFirewallLeaseRewrite(ctx, change); err != nil {
		t.Fatal(err)
	}
	rows, err := store.UnexpiredBlocks(ctx, now)
	if err != nil {
		t.Fatal(err)
	}
	got := make(map[netip.Addr]BlockRow, len(rows))
	for _, row := range rows {
		got[row.IP] = row
	}
	if len(got) != 3 || got[detectedIP].IP.IsValid() || got[replaceIP].RuleID != "new-rule" || !got[replaceIP].ExpiresAt.Equal(replacement.New.ExpiresAt) || got[manualIP].Origin != "manual" || got[staleIP].RuleID != "add-rule" {
		t.Fatalf("rewritten leases = %+v", rows)
	}
}

func TestApplyFirewallLeaseRewriteCASAndTransactionRollback(t *testing.T) {
	store, err := Open(filepath.Join(t.TempDir(), "rewrite-rollback.sqlite"))
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	ctx := context.Background()
	now := time.Now().UTC().Truncate(time.Millisecond)
	ip := netip.MustParseAddr("192.0.2.10")
	started, expires := now.Add(-time.Minute), now.Add(time.Hour)
	if err := store.RecordBlock(ctx, ip, "rule", started, expires); err != nil {
		t.Fatal(err)
	}
	current, err := store.UnexpiredBlocks(ctx, now)
	if err != nil {
		t.Fatal(err)
	}
	old := FirewallLeaseTarget{IP: ip, RuleID: "rule", ActionID: "action", Backend: "nftables", StartedAt: started, ExpiresAt: expires}
	stale := append([]BlockRow(nil), current...)
	stale[0].ExpiresAt = stale[0].ExpiresAt.Add(time.Second)
	if err := store.ApplyFirewallLeaseRewrite(ctx, FirewallLeaseRewrite{AsOf: now, ExpectedCurrent: stale, Release: []FirewallLeaseTarget{old}}); err == nil {
		t.Fatal("stale current rows were accepted")
	}

	newLease := FirewallLeaseTarget{IP: ip, RuleID: "replacement", ActionID: "action", Backend: "nftables", StartedAt: now, ExpiresAt: now.Add(2 * time.Hour)}
	if _, err := store.db.ExecContext(ctx, `CREATE TRIGGER reject_rewrite_insert BEFORE INSERT ON active_blocks WHEN NEW.rule_id='replacement' BEGIN SELECT RAISE(ABORT,'injected insert failure'); END`); err != nil {
		t.Fatal(err)
	}
	err = store.ApplyFirewallLeaseRewrite(ctx, FirewallLeaseRewrite{AsOf: now, ExpectedCurrent: current, Replace: []FirewallLeaseReplacement{{Old: old, New: newLease}}})
	if err == nil {
		t.Fatal("injected insert failure was ignored")
	}
	after, err := store.UnexpiredBlocks(ctx, now)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(after, current) {
		t.Fatalf("failed transaction changed active rows: before=%+v after=%+v", current, after)
	}
}
