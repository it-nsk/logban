package action

import (
	"context"
	"fmt"
	"net/netip"
	"reflect"
	"sort"
)

// Router selects the enforcement backend from the already validated rule ID.
// It keeps blockmanager independent of concrete firewall implementations while
// still allowing a hybrid policy to use more than one backend.
type Router struct {
	ByRule        map[string]Action
	All           []Action
	ByBackend     map[string]Action
	BackendByRule map[string]string
}

func (router Router) Apply(ctx context.Context, request BlockRequest) Result {
	backend := router.ByRule[request.RuleID]
	if backend == nil {
		return Result{Status: StatusFailed, IP: request.IP, ExpiresAt: request.ExpiresAt, Err: fmt.Errorf("no block backend configured for rule %q", request.RuleID)}
	}
	return backend.Apply(ctx, request)
}

// ApplyBackend applies one request through an explicitly selected backend.
// When a rule ID is present, the configured rule-to-backend mapping must agree
// before any action is called.
func (router Router) ApplyBackend(ctx context.Context, backendKey string, request BlockRequest) Result {
	if err := request.Validate(); err != nil {
		return Result{Status: StatusFailed, IP: request.IP, ExpiresAt: request.ExpiresAt, Err: err}
	}
	backend := router.ByBackend[backendKey]
	if backendKey == "" || backend == nil {
		return Result{Status: StatusFailed, IP: request.IP, ExpiresAt: request.ExpiresAt, Err: fmt.Errorf("no block backend configured for key %q", backendKey)}
	}
	if request.RuleID != "" {
		if err := router.ValidateBackendForRule(request.RuleID, backendKey); err != nil {
			return Result{Status: StatusFailed, IP: request.IP, ExpiresAt: request.ExpiresAt, Err: err}
		}
	}
	return backend.Apply(ctx, request)
}

func (router Router) ValidateBackendForRule(ruleID, backendKey string) error {
	backend := router.ByBackend[backendKey]
	configured, ok := router.BackendByRule[ruleID]
	if backendKey == "" || backend == nil || !ok || configured != backendKey || !sameAction(router.ByRule[ruleID], backend) {
		return fmt.Errorf("rule %q is not configured for backend %q", ruleID, backendKey)
	}
	return nil
}

func sameAction(left, right Action) bool {
	if left == nil || right == nil {
		return false
	}
	leftValue, rightValue := reflect.ValueOf(left), reflect.ValueOf(right)
	if leftValue.Type() != rightValue.Type() {
		return false
	}
	return leftValue.Type().Comparable() && leftValue.Interface() == rightValue.Interface()
}

// RemoveBackend removes one address from exactly the selected backend. It
// fails closed when the key is unknown and never falls back to all backends.
func (router Router) RemoveBackend(ctx context.Context, backendKey string, ip netip.Addr) Result {
	if !ip.IsValid() {
		return Result{Status: StatusFailed, IP: ip, Err: fmt.Errorf("remove IP is invalid")}
	}
	backend := router.ByBackend[backendKey]
	if backendKey == "" || backend == nil {
		return Result{Status: StatusFailed, IP: ip, Err: fmt.Errorf("no block backend configured for key %q", backendKey)}
	}
	return backend.Remove(ctx, ip)
}

// ReadManagedBlocksByBackend returns separate snapshots so identical IPs in
// different firewall backends retain their provenance.
func (router Router) ReadManagedBlocksByBackend(ctx context.Context) (map[string][]ManagedBlock, error) {
	keys := make([]string, 0, len(router.ByBackend))
	for key := range router.ByBackend {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	result := make(map[string][]ManagedBlock, len(keys))
	for _, key := range keys {
		backend := router.ByBackend[key]
		reader, ok := backend.(ManagedBlockReader)
		if !ok {
			return nil, fmt.Errorf("backend %q cannot read managed firewall blocks", key)
		}
		blocks, err := reader.ReadManagedBlocks(ctx)
		if err != nil {
			return nil, fmt.Errorf("read managed blocks from backend %q: %w", key, err)
		}
		result[key] = append([]ManagedBlock(nil), blocks...)
	}
	return result, nil
}

// Remove attempts every configured backend because an unblock request has only
// an address, not the originating rule. Each backend is required to leave
// foreign firewall state untouched, so this is safe and idempotent.
func (router Router) Remove(ctx context.Context, ip netip.Addr) Result {
	if len(router.All) == 0 {
		return Result{Status: StatusAlreadyAbsent, IP: ip, Reason: "no firewall backend is configured"}
	}
	removed := false
	for _, backend := range router.All {
		result := backend.Remove(ctx, ip)
		if result.Status == StatusRemoved {
			removed = true
			continue
		}
		if result.Status != StatusAlreadyAbsent {
			return result
		}
	}
	if removed {
		return Result{Status: StatusRemoved, IP: ip}
	}
	return Result{Status: StatusAlreadyAbsent, IP: ip, Reason: "address is absent from all configured firewall backends"}
}

func (router Router) ReadManagedBlocks(ctx context.Context) ([]ManagedBlock, error) {
	seen := map[netip.Addr]ManagedBlock{}
	for _, backend := range router.All {
		reader, ok := backend.(ManagedBlockReader)
		if !ok {
			continue
		}
		blocks, err := reader.ReadManagedBlocks(ctx)
		if err != nil {
			return nil, err
		}
		for _, block := range blocks {
			if old, ok := seen[block.IP]; !ok || block.ExpiresAt.After(old.ExpiresAt) {
				seen[block.IP] = block
			}
		}
	}
	result := make([]ManagedBlock, 0, len(seen))
	for _, block := range seen {
		result = append(result, block)
	}
	return result, nil
}
