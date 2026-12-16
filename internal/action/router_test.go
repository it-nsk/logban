package action

import (
	"context"
	"errors"
	"net/netip"
	"reflect"
	"strings"
	"testing"
	"time"
)

type routerTestBackend struct {
	applyRequests []BlockRequest
	removed       []netip.Addr
	blocks        []ManagedBlock
	readErr       error
}

func (backend *routerTestBackend) Apply(_ context.Context, request BlockRequest) Result {
	backend.applyRequests = append(backend.applyRequests, request)
	return Result{Status: StatusApplied, IP: request.IP, ExpiresAt: request.ExpiresAt}
}

func (backend *routerTestBackend) Remove(_ context.Context, ip netip.Addr) Result {
	backend.removed = append(backend.removed, ip)
	return Result{Status: StatusRemoved, IP: ip}
}

func (backend *routerTestBackend) ReadManagedBlocks(context.Context) ([]ManagedBlock, error) {
	return append([]ManagedBlock(nil), backend.blocks...), backend.readErr
}

func TestRouterBackendScopedApplyRemoveAndRead(t *testing.T) {
	ip := netip.MustParseAddr("192.0.2.10")
	expires := time.Date(2026, 12, 16, 12, 0, 0, 0, time.UTC)
	nft := &routerTestBackend{blocks: []ManagedBlock{{IP: ip, ExpiresAt: expires}}}
	ipt := &routerTestBackend{blocks: []ManagedBlock{{IP: ip, ExpiresAt: expires.Add(time.Minute)}}}
	router := Router{
		ByRule:        map[string]Action{"rule-nft": nft, "rule-ipt": ipt},
		ByBackend:     map[string]Action{"nftables": nft, "iptables": ipt},
		BackendByRule: map[string]string{"rule-nft": "nftables", "rule-ipt": "iptables"},
		All:           []Action{nft, ipt},
	}
	request := BlockRequest{IP: ip, ExpiresAt: expires, RuleID: "rule-nft"}
	result := router.ApplyBackend(context.Background(), "nftables", request)
	if result.Status != StatusApplied || !reflect.DeepEqual(nft.applyRequests, []BlockRequest{request}) || len(ipt.applyRequests) != 0 {
		t.Fatalf("backend apply result=%+v nft=%+v ipt=%+v", result, nft.applyRequests, ipt.applyRequests)
	}
	if got := router.RemoveBackend(context.Background(), "iptables", ip); got.Status != StatusRemoved || !reflect.DeepEqual(ipt.removed, []netip.Addr{ip}) || len(nft.removed) != 0 {
		t.Fatalf("backend remove result=%+v nft=%v ipt=%v", got, nft.removed, ipt.removed)
	}
	blocks, err := router.ReadManagedBlocksByBackend(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(blocks["nftables"], nft.blocks) || !reflect.DeepEqual(blocks["iptables"], ipt.blocks) {
		t.Fatalf("backend snapshots lost source identity: %+v", blocks)
	}
}

func TestRouterBackendScopedOperationsFailClosedOnUnknownOrMismatchedKey(t *testing.T) {
	backend, other := &routerTestBackend{}, &routerTestBackend{}
	router := Router{
		ByRule:        map[string]Action{"rule-a": backend},
		ByBackend:     map[string]Action{"nftables": backend, "iptables": other},
		BackendByRule: map[string]string{"rule-a": "nftables"},
	}
	request := BlockRequest{IP: netip.MustParseAddr("192.0.2.11"), ExpiresAt: time.Now().Add(time.Hour), RuleID: "rule-a"}
	if result := router.ApplyBackend(context.Background(), "missing", request); result.Status != StatusFailed || result.Err == nil {
		t.Fatalf("unknown backend apply = %+v", result)
	}
	if result := router.ApplyBackend(context.Background(), "iptables", request); result.Status != StatusFailed || result.Err == nil {
		t.Fatalf("rule/backend mismatch apply = %+v", result)
	}
	router.ByRule["rule-a"] = other // Make the action mapping itself inconsistent too.
	if result := router.ApplyBackend(context.Background(), "nftables", request); result.Status != StatusFailed || result.Err == nil {
		t.Fatalf("inconsistent rule action mapping = %+v", result)
	}
	if result := router.RemoveBackend(context.Background(), "missing", request.IP); result.Status != StatusFailed || result.Err == nil {
		t.Fatalf("unknown backend remove = %+v", result)
	}
	if len(backend.applyRequests) != 0 || len(backend.removed) != 0 || len(other.applyRequests) != 0 || len(other.removed) != 0 {
		t.Fatalf("failed closed operations mutated backend: nft apply=%v remove=%v; ipt apply=%v remove=%v", backend.applyRequests, backend.removed, other.applyRequests, other.removed)
	}
}

func TestRouterBackendScopedOperationsRejectInvalidRequestsBeforeAction(t *testing.T) {
	backend := &routerTestBackend{}
	router := Router{
		ByBackend:     map[string]Action{"nftables": backend},
		BackendByRule: map[string]string{"rule-a": "nftables"},
	}
	if result := router.ApplyBackend(context.Background(), "nftables", BlockRequest{RuleID: "rule-a"}); result.Status != StatusFailed || result.Err == nil {
		t.Fatalf("invalid apply request = %+v", result)
	}
	if result := router.RemoveBackend(context.Background(), "nftables", netip.Addr{}); result.Status != StatusFailed || result.Err == nil {
		t.Fatalf("invalid remove address = %+v", result)
	}
	if len(backend.applyRequests) != 0 || len(backend.removed) != 0 {
		t.Fatalf("invalid requests reached backend: apply=%v remove=%v", backend.applyRequests, backend.removed)
	}
}

func TestRouterBackendScopedReadFailsClosedOnAmbiguousCapability(t *testing.T) {
	backend := &routerTestBackend{}
	router := Router{ByBackend: map[string]Action{"nftables": backend, "iptables": DryRun{}}}
	if _, err := router.ReadManagedBlocksByBackend(context.Background()); err == nil || !strings.Contains(err.Error(), `backend "iptables" cannot read`) {
		t.Fatalf("read capability error=%v", err)
	}
	if len(backend.removed) != 0 || len(backend.applyRequests) != 0 {
		t.Fatal("read capability failure mutated a backend")
	}

	backend.readErr = errors.New("firewall unavailable")
	router = Router{ByBackend: map[string]Action{"nftables": backend}}
	if _, err := router.ReadManagedBlocksByBackend(context.Background()); err == nil || !strings.Contains(err.Error(), "firewall unavailable") {
		t.Fatalf("backend read error=%v", err)
	}
}

func TestRouterLegacyRemoveStillAttemptsAllBackends(t *testing.T) {
	ip := netip.MustParseAddr("192.0.2.12")
	nft, ipt := &routerTestBackend{}, &routerTestBackend{}
	router := Router{All: []Action{nft, ipt}}
	result := router.Remove(context.Background(), ip)
	if result.Status != StatusRemoved || len(nft.removed) != 1 || len(ipt.removed) != 1 {
		t.Fatalf("legacy remove result=%+v nft=%v ipt=%v", result, nft.removed, ipt.removed)
	}
}
