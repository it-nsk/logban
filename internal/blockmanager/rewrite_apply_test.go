package blockmanager

import (
	"context"
	"fmt"
	"net/netip"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/it-nsk/logban/internal/action"
	"github.com/it-nsk/logban/internal/storage"
)

type rewriteBackend struct {
	blocks        map[netip.Addr]time.Time
	applyCalls    []action.BlockRequest
	removeCalls   []netip.Addr
	failApply     bool
	failNextApply bool
	failRemoveIP  netip.Addr
	onApply       func(action.BlockRequest)
}

func (backend *rewriteBackend) Apply(_ context.Context, request action.BlockRequest) action.Result {
	backend.applyCalls = append(backend.applyCalls, request)
	if backend.onApply != nil {
		backend.onApply(request)
		backend.onApply = nil
	}
	if backend.failApply || backend.failNextApply {
		backend.failNextApply = false
		return action.Result{Status: action.StatusFailed, IP: request.IP, ExpiresAt: request.ExpiresAt, Err: fmt.Errorf("injected apply failure")}
	}
	if backend.blocks[request.IP] != (time.Time{}) {
		return action.Result{Status: action.StatusAlreadyActive, IP: request.IP}
	}
	backend.blocks[request.IP] = request.ExpiresAt
	return action.Result{Status: action.StatusApplied, IP: request.IP, ExpiresAt: request.ExpiresAt}
}

func TestApplyFirewallLeaseRewriteSameBackendReplacementRestoresOldExpiryOnFailure(t *testing.T) {
	manager, store := newTestManager(t, &testAction{})
	ctx := context.Background()
	now := time.Now().UTC().Truncate(time.Millisecond)
	ip := netip.MustParseAddr("192.0.2.19")
	oldStarted, oldExpiry := now.Add(-time.Minute), now.Add(time.Hour)
	newExpiry := now.Add(2 * time.Hour)
	if err := store.RecordBlock(ctx, ip, "old-rule", oldStarted, oldExpiry); err != nil {
		t.Fatal(err)
	}
	current, err := store.UnexpiredBlocks(ctx, now)
	if err != nil {
		t.Fatal(err)
	}
	backend := &rewriteBackend{blocks: map[netip.Addr]time.Time{ip: oldExpiry}, failNextApply: true}
	manager.action = action.Router{
		ByBackend:     map[string]action.Action{"nftables": backend},
		BackendByRule: map[string]string{"old-rule": "nftables", "new-rule": "nftables"},
		ByRule:        map[string]action.Action{"old-rule": backend, "new-rule": backend},
	}
	old := storage.FirewallLeaseTarget{IP: ip, RuleID: "old-rule", ActionID: "old-action", Backend: "nftables", StartedAt: oldStarted, ExpiresAt: oldExpiry}
	newLease := storage.FirewallLeaseTarget{IP: ip, RuleID: "new-rule", ActionID: "new-action", Backend: "nftables", StartedAt: now, ExpiresAt: newExpiry}
	err = manager.ApplyFirewallLeaseRewrite(ctx, storage.FirewallLeaseRewrite{AsOf: now, ExpectedCurrent: current, Replace: []storage.FirewallLeaseReplacement{{Old: old, New: newLease}}})
	if err == nil || !strings.Contains(err.Error(), "injected apply failure") || strings.Contains(err.Error(), "compensation failed") {
		t.Fatalf("same-backend replacement error=%v", err)
	}
	if backend.blocks[ip] != oldExpiry {
		t.Fatalf("old physical expiry was not restored: got=%s want=%s", backend.blocks[ip], oldExpiry)
	}
	rows, err := store.UnexpiredBlocks(ctx, now)
	if err != nil || len(rows) != 1 || rows[0].RuleID != "old-rule" || !rows[0].ExpiresAt.Equal(oldExpiry) {
		t.Fatalf("old DB lease was not preserved: rows=%+v err=%v", rows, err)
	}
}

func (backend *rewriteBackend) Remove(_ context.Context, ip netip.Addr) action.Result {
	backend.removeCalls = append(backend.removeCalls, ip)
	if backend.failRemoveIP.IsValid() && backend.failRemoveIP == ip {
		return action.Result{Status: action.StatusFailed, IP: ip, Err: fmt.Errorf("injected remove failure")}
	}
	if backend.blocks[ip] == (time.Time{}) {
		return action.Result{Status: action.StatusAlreadyAbsent, IP: ip}
	}
	delete(backend.blocks, ip)
	return action.Result{Status: action.StatusRemoved, IP: ip}
}

func (backend *rewriteBackend) ReadManagedBlocks(context.Context) ([]action.ManagedBlock, error) {
	blocks := make([]action.ManagedBlock, 0, len(backend.blocks))
	for ip, expires := range backend.blocks {
		blocks = append(blocks, action.ManagedBlock{IP: ip, ExpiresAt: expires})
	}
	return blocks, nil
}

func TestApplyFirewallLeaseRewriteAddsAndReleasesWithoutTouchingKeepPreserveOrChallenge(t *testing.T) {
	manager, store := newTestManager(t, &testAction{})
	ctx := context.Background()
	now := time.Now().UTC().Truncate(time.Millisecond)
	keepIP := netip.MustParseAddr("192.0.2.1")
	preserveIP := netip.MustParseAddr("192.0.2.2")
	releaseIP := netip.MustParseAddr("192.0.2.3")
	addIP := netip.MustParseAddr("192.0.2.4")
	keepExpiry, preserveExpiry, releaseExpiry := now.Add(3*time.Hour), now.Add(2*time.Hour), now.Add(time.Hour)
	for _, record := range []struct {
		ip     netip.Addr
		rule   string
		action string
		expiry time.Time
	}{
		{keepIP, "keep-rule", "nftables", keepExpiry},
		{preserveIP, "manual-rule", "manual", preserveExpiry},
		{releaseIP, "release-rule", "nftables", releaseExpiry},
	} {
		var err error
		if record.action == "manual" {
			err = store.RecordBlockWithAction(ctx, record.ip, record.rule, record.action, now.Add(-time.Minute), record.expiry)
		} else {
			err = store.RecordBlock(ctx, record.ip, record.rule, now.Add(-time.Minute), record.expiry)
		}
		if err != nil {
			t.Fatal(err)
		}
	}
	challenge := storage.SoftBlockLease{SiteID: "main", RuleID: "challenge-rule", SourceID: "web", IP: releaseIP, CreatedAt: now.Add(-time.Minute), ExpiresAt: now.Add(time.Hour)}
	if err := store.CreateSoftBlockLease(ctx, challenge); err != nil {
		t.Fatal(err)
	}
	challengeBefore, err := store.SoftBlockDecisions(ctx)
	if err != nil {
		t.Fatal(err)
	}
	eventsBefore, err := store.SoftBlockEvents(ctx, 10)
	if err != nil {
		t.Fatal(err)
	}
	current, err := store.UnexpiredBlocks(ctx, now)
	if err != nil {
		t.Fatal(err)
	}
	nft := &rewriteBackend{blocks: map[netip.Addr]time.Time{keepIP: keepExpiry, preserveIP: preserveExpiry, releaseIP: releaseExpiry}}
	ipt := &rewriteBackend{blocks: map[netip.Addr]time.Time{}}
	router := action.Router{
		ByBackend:     map[string]action.Action{"nftables": nft, "iptables": ipt},
		BackendByRule: map[string]string{"keep-rule": "nftables", "release-rule": "nftables", "add-rule": "iptables", "manual-rule": "nftables"},
		ByRule:        map[string]action.Action{"keep-rule": nft, "release-rule": nft, "add-rule": ipt, "manual-rule": nft},
		All:           []action.Action{nft, ipt},
	}
	manager.action = router
	add := storage.FirewallLeaseTarget{IP: addIP, RuleID: "add-rule", ActionID: "add-action", Backend: "iptables", StartedAt: now, ExpiresAt: now.Add(4 * time.Hour)}
	release := storage.FirewallLeaseTarget{IP: releaseIP, RuleID: "release-rule", ActionID: "release-action", Backend: "nftables", StartedAt: now.Add(-time.Minute), ExpiresAt: releaseExpiry}
	if err := manager.ApplyFirewallLeaseRewrite(ctx, storage.FirewallLeaseRewrite{AsOf: now, ExpectedCurrent: current, Add: []storage.FirewallLeaseTarget{add}, Release: []storage.FirewallLeaseTarget{release}}); err != nil {
		t.Fatal(err)
	}
	rows, err := store.UnexpiredBlocks(ctx, now)
	if err != nil {
		t.Fatal(err)
	}
	got := make(map[netip.Addr]storage.BlockRow, len(rows))
	for _, row := range rows {
		got[row.IP] = row
	}
	if len(got) != 3 || got[keepIP].IP != keepIP || got[preserveIP].Origin != "manual" || got[addIP].RuleID != "add-rule" {
		t.Fatalf("active rows after rewrite = %+v", rows)
	}
	if _, exists := got[releaseIP]; exists {
		t.Fatalf("release row remains active: %+v", got[releaseIP])
	}
	if nft.blocks[keepIP] != keepExpiry || nft.blocks[preserveIP] != preserveExpiry || nft.blocks[releaseIP] != (time.Time{}) || ipt.blocks[addIP] != add.ExpiresAt {
		t.Fatalf("backend state after rewrite nft=%v ipt=%v", nft.blocks, ipt.blocks)
	}
	challengeAfter, err := store.SoftBlockDecisions(ctx)
	if err != nil {
		t.Fatal(err)
	}
	eventsAfter, err := store.SoftBlockEvents(ctx, 10)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(challengeAfter, challengeBefore) || !reflect.DeepEqual(eventsAfter, eventsBefore) {
		t.Fatalf("challenge data changed: decisions before=%+v after=%+v events before=%+v after=%+v", challengeBefore, challengeAfter, eventsBefore, eventsAfter)
	}
}

func TestApplyFirewallLeaseRewriteBackendFailureLeavesDBUntouched(t *testing.T) {
	manager, store := newTestManager(t, &testAction{})
	now := time.Now().UTC().Truncate(time.Millisecond)
	current, err := store.UnexpiredBlocks(context.Background(), now)
	if err != nil {
		t.Fatal(err)
	}
	firstIP, failedIP := netip.MustParseAddr("192.0.2.20"), netip.MustParseAddr("192.0.2.21")
	nft := &rewriteBackend{blocks: map[netip.Addr]time.Time{}}
	ipt := &rewriteBackend{blocks: map[netip.Addr]time.Time{}, failApply: true}
	manager.action = action.Router{
		ByBackend:     map[string]action.Action{"nftables": nft, "iptables": ipt},
		BackendByRule: map[string]string{"rule-nft": "nftables", "rule-ipt": "iptables"},
		ByRule:        map[string]action.Action{"rule-nft": nft, "rule-ipt": ipt},
	}
	first := storage.FirewallLeaseTarget{IP: firstIP, RuleID: "rule-nft", ActionID: "action-nft", Backend: "nftables", StartedAt: now, ExpiresAt: now.Add(time.Hour)}
	failed := storage.FirewallLeaseTarget{IP: failedIP, RuleID: "rule-ipt", ActionID: "action-ipt", Backend: "iptables", StartedAt: now, ExpiresAt: now.Add(time.Hour)}
	err = manager.ApplyFirewallLeaseRewrite(context.Background(), storage.FirewallLeaseRewrite{AsOf: now, ExpectedCurrent: current, Add: []storage.FirewallLeaseTarget{first, failed}})
	if err == nil || !strings.Contains(err.Error(), "injected apply failure") {
		t.Fatalf("backend failure error=%v", err)
	}
	rows, err := store.UnexpiredBlocks(context.Background(), now)
	if err != nil || len(rows) != 0 || nft.blocks[firstIP] != (time.Time{}) || ipt.blocks[failedIP] != (time.Time{}) || len(nft.removeCalls) != 1 {
		t.Fatalf("backend failure changed state rows=%+v err=%v nft=%v ipt=%v", rows, err, nft.blocks, ipt.blocks)
	}
}

func TestApplyFirewallLeaseRewriteAcceptsOnlySubsecondBackendExpiryDifference(t *testing.T) {
	for _, offset := range []time.Duration{500 * time.Millisecond, 1500 * time.Millisecond} {
		t.Run(offset.String(), func(t *testing.T) {
			manager, store := newTestManager(t, &testAction{})
			now := time.Now().UTC().Truncate(time.Millisecond)
			current, err := store.UnexpiredBlocks(context.Background(), now)
			if err != nil {
				t.Fatal(err)
			}
			ip := netip.MustParseAddr("192.0.2.25")
			plannedExpiry := now.Add(time.Hour)
			backend := &rewriteBackend{blocks: map[netip.Addr]time.Time{ip: plannedExpiry.Add(offset)}}
			manager.action = action.Router{ByBackend: map[string]action.Action{"nftables": backend}, BackendByRule: map[string]string{"rule": "nftables"}, ByRule: map[string]action.Action{"rule": backend}}
			target := storage.FirewallLeaseTarget{IP: ip, RuleID: "rule", ActionID: "action", Backend: "nftables", StartedAt: now, ExpiresAt: plannedExpiry}
			err = manager.ApplyFirewallLeaseRewrite(context.Background(), storage.FirewallLeaseRewrite{AsOf: now, ExpectedCurrent: current, Add: []storage.FirewallLeaseTarget{target}})
			if offset < time.Second {
				if err != nil {
					t.Fatalf("subsecond backend expiry difference rejected: %v", err)
				}
				rows, err := store.UnexpiredBlocks(context.Background(), now)
				if err != nil || len(rows) != 1 || !rows[0].ExpiresAt.Equal(plannedExpiry) {
					t.Fatalf("DB did not preserve exact planned expiry: rows=%+v err=%v", rows, err)
				}
				if len(backend.applyCalls) != 0 {
					t.Fatalf("adopted existing backend state was unexpectedly applied: %v", backend.applyCalls)
				}
			} else {
				if err == nil || !strings.Contains(err.Error(), "ambiguous existing managed backend state") {
					t.Fatalf("large backend expiry difference error=%v", err)
				}
				rows, err := store.UnexpiredBlocks(context.Background(), now)
				if err != nil || len(rows) != 0 || len(backend.applyCalls) != 0 {
					t.Fatalf("rejected target mutated state: rows=%+v err=%v calls=%v", rows, err, backend.applyCalls)
				}
			}
		})
	}
}

func TestApplyFirewallLeaseRewriteRejectsDuplicateIPOperationsBeforeBackend(t *testing.T) {
	manager, store := newTestManager(t, &testAction{})
	ctx := context.Background()
	now := time.Now().UTC().Truncate(time.Millisecond)
	current, err := store.UnexpiredBlocks(ctx, now)
	if err != nil {
		t.Fatal(err)
	}
	ip := netip.MustParseAddr("192.0.2.25")
	backend := &rewriteBackend{blocks: map[netip.Addr]time.Time{}}
	manager.action = action.Router{
		ByRule:        map[string]action.Action{"rule": backend},
		ByBackend:     map[string]action.Action{"nftables": backend},
		BackendByRule: map[string]string{"rule": "nftables"},
	}
	target := storage.FirewallLeaseTarget{IP: ip, RuleID: "rule", ActionID: "action", Backend: "nftables", StartedAt: now, ExpiresAt: now.Add(time.Hour)}
	err = manager.ApplyFirewallLeaseRewrite(ctx, storage.FirewallLeaseRewrite{
		AsOf: now, ExpectedCurrent: current,
		Add: []storage.FirewallLeaseTarget{target}, Release: []storage.FirewallLeaseTarget{target},
	})
	if err == nil || !strings.Contains(err.Error(), "appears in both add and release") {
		t.Fatalf("duplicate operation error=%v", err)
	}
	if len(backend.applyCalls) != 0 || len(backend.removeCalls) != 0 {
		t.Fatalf("duplicate plan reached backend: apply=%v remove=%v", backend.applyCalls, backend.removeCalls)
	}
}

func TestApplyFirewallLeaseRewriteDBConflictCompensatesAndReportsCompensationFailure(t *testing.T) {
	for _, failCompensation := range []bool{false, true} {
		t.Run(fmt.Sprintf("compensation_failure_%t", failCompensation), func(t *testing.T) {
			manager, store := newTestManager(t, &testAction{})
			now := time.Now().UTC().Truncate(time.Millisecond)
			current, err := store.UnexpiredBlocks(context.Background(), now)
			if err != nil {
				t.Fatal(err)
			}
			ip := netip.MustParseAddr("192.0.2.30")
			concurrentIP := netip.MustParseAddr("192.0.2.31")
			backend := &rewriteBackend{blocks: map[netip.Addr]time.Time{}}
			backend.onApply = func(action.BlockRequest) {
				if err := store.RecordBlock(context.Background(), concurrentIP, "concurrent", now, now.Add(time.Hour)); err != nil {
					t.Errorf("inject concurrent storage change: %v", err)
				}
			}
			if failCompensation {
				backend.failRemoveIP = ip
			}
			manager.action = action.Router{ByBackend: map[string]action.Action{"nftables": backend}, BackendByRule: map[string]string{"rule": "nftables"}, ByRule: map[string]action.Action{"rule": backend}}
			target := storage.FirewallLeaseTarget{IP: ip, RuleID: "rule", ActionID: "action", Backend: "nftables", StartedAt: now, ExpiresAt: now.Add(time.Hour)}
			err = manager.ApplyFirewallLeaseRewrite(context.Background(), storage.FirewallLeaseRewrite{AsOf: now, ExpectedCurrent: current, Add: []storage.FirewallLeaseTarget{target}})
			if err == nil || !strings.Contains(err.Error(), "changed since rewrite plan") {
				t.Fatalf("CAS error=%v", err)
			}
			if failCompensation && !strings.Contains(err.Error(), "compensation failed") {
				t.Fatalf("missing compensation failure in error: %v", err)
			}
			if !failCompensation && backend.blocks[ip] != (time.Time{}) {
				t.Fatalf("new backend lease was not compensated: %v", backend.blocks)
			}
			rows, err := store.UnexpiredBlocks(context.Background(), now)
			if err != nil || len(rows) != 1 || rows[0].IP != concurrentIP {
				t.Fatalf("CAS failure DB rows=%+v err=%v", rows, err)
			}
		})
	}
}
