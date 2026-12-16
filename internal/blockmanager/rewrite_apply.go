package blockmanager

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"sort"
	"time"

	"github.com/it-nsk/logban/internal/action"
	"github.com/it-nsk/logban/internal/blockpolicy"
	"github.com/it-nsk/logban/internal/storage"
)

type rewriteUndo struct {
	remove bool
	target storage.FirewallLeaseTarget
}

// ApplyFirewallLeaseRewrite executes only backend-scoped firewall operations
// in the supplied, already-confirmed rewrite. It snapshots all configured
// managed sets, applies each operation, atomically compare-and-swaps SQLite,
// and compensates completed backend changes if any later step fails.
// The caller must hold storage.AcquireDatabaseRuntimeLock for the database for
// the whole operation; app.Run holds the same lock for its lifetime.
func (manager *Manager) ApplyFirewallLeaseRewrite(ctx context.Context, rewrite storage.FirewallLeaseRewrite) error {
	manager.mu.Lock()
	defer manager.mu.Unlock()

	router, ok := manager.action.(action.Router)
	if !ok {
		if pointer, pointerOK := manager.action.(*action.Router); pointerOK && pointer != nil {
			router, ok = *pointer, true
		}
	}
	if !ok {
		return fmt.Errorf("firewall rewrite requires a backend-indexed action router")
	}
	if rewrite.AsOf.IsZero() {
		return fmt.Errorf("firewall rewrite requires an as-of time")
	}
	current, err := manager.store.UnexpiredBlocks(ctx, rewrite.AsOf)
	if err != nil {
		return fmt.Errorf("read current firewall leases before rewrite: %w", err)
	}
	if !sameRewriteRows(current, rewrite.ExpectedCurrent) {
		return fmt.Errorf("active firewall leases changed since rewrite plan was read")
	}
	backendState, err := router.ReadManagedBlocksByBackend(ctx)
	if err != nil {
		return fmt.Errorf("snapshot managed firewall backends: %w", err)
	}
	locations, err := indexBackendBlocks(backendState)
	if err != nil {
		return err
	}
	if err := validateRewriteOperations(rewrite, current, router, locations); err != nil {
		return err
	}

	undo := make([]rewriteUndo, 0, len(rewrite.Add)+len(rewrite.Replace)*2+len(rewrite.Release))
	rollback := func(cause error) error {
		var failures []error
		for i := len(undo) - 1; i >= 0; i-- {
			operation := undo[i]
			if operation.remove {
				result := router.RemoveBackend(ctx, operation.target.Backend, operation.target.IP)
				if result.Status != action.StatusRemoved && result.Status != action.StatusAlreadyAbsent {
					failures = append(failures, fmt.Errorf("remove newly applied %s lease %s during compensation: %s: %w", operation.target.Backend, operation.target.IP, result.Status, result.Err))
				}
				continue
			}
			result := router.ApplyBackend(ctx, operation.target.Backend, action.BlockRequest{IP: operation.target.IP, RuleID: operation.target.RuleID, ExpiresAt: operation.target.ExpiresAt})
			if result.Status == action.StatusApplied && result.ExpiresAt.Equal(operation.target.ExpiresAt) {
				continue
			}
			if result.Status == action.StatusAlreadyActive && backendLeaseMatches(ctx, router, operation.target) {
				continue
			}
			failures = append(failures, fmt.Errorf("restore prior %s lease %s during compensation: %s: %w", operation.target.Backend, operation.target.IP, result.Status, result.Err))
		}
		if len(failures) > 0 {
			return fmt.Errorf("%w; compensation failed: %w", cause, errors.Join(failures...))
		}
		return cause
	}
	applyTarget := func(target storage.FirewallLeaseTarget) error {
		if existing, found := locations[target.IP.Unmap()][target.Backend]; found {
			if !expiryMatches(existing, target.ExpiresAt) {
				return fmt.Errorf("backend %q already has %s with a different expiry", target.Backend, target.IP)
			}
			return nil // Adopt an exact pre-existing managed lease; do not compensate it.
		}
		result := router.ApplyBackend(ctx, target.Backend, action.BlockRequest{IP: target.IP, RuleID: target.RuleID, ExpiresAt: target.ExpiresAt})
		if result.Status != action.StatusApplied || !result.ExpiresAt.Equal(target.ExpiresAt) {
			return fmt.Errorf("apply firewall lease %s through %s: status=%s error=%v", target.IP, target.Backend, result.Status, result.Err)
		}
		undo = append(undo, rewriteUndo{remove: true, target: target})
		if locations[target.IP.Unmap()] == nil {
			locations[target.IP.Unmap()] = make(map[string]time.Time)
		}
		locations[target.IP.Unmap()][target.Backend] = target.ExpiresAt
		return nil
	}
	removeTarget := func(target storage.FirewallLeaseTarget) error {
		result := router.RemoveBackend(ctx, target.Backend, target.IP)
		if result.Status != action.StatusRemoved {
			return fmt.Errorf("remove firewall lease %s through %s: status=%s error=%v", target.IP, target.Backend, result.Status, result.Err)
		}
		undo = append(undo, rewriteUndo{target: target})
		delete(locations[target.IP.Unmap()], target.Backend)
		return nil
	}

	for _, target := range rewrite.Add {
		if err := applyTarget(target); err != nil {
			return rollback(err)
		}
	}
	for _, replacement := range rewrite.Replace {
		if replacement.Old.Backend == replacement.New.Backend {
			// Same-set Apply is idempotent and does not change an existing TTL.
			// Remove first, then add the exact new lease; rollback restores old.
			if err := removeTarget(replacement.Old); err != nil {
				return rollback(err)
			}
			if err := applyTarget(replacement.New); err != nil {
				return rollback(err)
			}
			continue
		}
		if err := applyTarget(replacement.New); err != nil {
			return rollback(err)
		}
		if err := removeTarget(replacement.Old); err != nil {
			return rollback(err)
		}
	}
	for _, target := range rewrite.Release {
		if err := removeTarget(target); err != nil {
			return rollback(err)
		}
	}
	if err := manager.store.ApplyFirewallLeaseRewrite(ctx, rewrite); err != nil {
		return rollback(fmt.Errorf("persist firewall lease rewrite: %w", err))
	}

	for _, target := range rewrite.Add {
		manager.rememberActive(blockpolicy.ActiveBlock{IP: target.IP.Unmap(), ExpiresAt: target.ExpiresAt})
	}
	for _, replacement := range rewrite.Replace {
		manager.rememberActive(blockpolicy.ActiveBlock{IP: replacement.New.IP.Unmap(), ExpiresAt: replacement.New.ExpiresAt})
	}
	for _, target := range rewrite.Release {
		delete(manager.active, target.IP.Unmap())
	}
	return nil
}

func validateRewriteOperations(rewrite storage.FirewallLeaseRewrite, current []storage.BlockRow, router action.Router, locations map[netip.Addr]map[string]time.Time) error {
	currentByIP := make(map[netip.Addr]storage.BlockRow, len(current))
	seenOperations := make(map[netip.Addr]string)
	claim := func(ip netip.Addr, operation string) error {
		ip = ip.Unmap()
		if old, exists := seenOperations[ip]; exists {
			return fmt.Errorf("firewall rewrite IP %s appears in both %s and %s", ip, old, operation)
		}
		seenOperations[ip] = operation
		return nil
	}
	for _, row := range current {
		currentByIP[row.IP.Unmap()] = row
	}
	validateNew := func(target storage.FirewallLeaseTarget) error {
		if err := validateRewriteTarget(target, rewrite.AsOf); err != nil {
			return err
		}
		if err := router.ValidateBackendForRule(target.RuleID, target.Backend); err != nil {
			return err
		}
		if _, exists := currentByIP[target.IP.Unmap()]; exists {
			return fmt.Errorf("add target %s is already present in active firewall rows", target.IP)
		}
		for backend, expiry := range locations[target.IP.Unmap()] {
			if backend != target.Backend || !expiryMatches(expiry, target.ExpiresAt) {
				return fmt.Errorf("add target %s has ambiguous existing managed backend state", target.IP)
			}
		}
		return nil
	}
	validateOld := func(target storage.FirewallLeaseTarget) error {
		if err := validateRewriteTarget(target, rewrite.AsOf); err != nil {
			return err
		}
		if err := router.ValidateBackendForRule(target.RuleID, target.Backend); err != nil {
			return fmt.Errorf("old lease backend mapping is unavailable: %w", err)
		}
		row, exists := currentByIP[target.IP.Unmap()]
		if !exists || row.Origin != "detected" || row.RuleID != target.RuleID || !row.StartedAt.Equal(target.StartedAt) || !row.ExpiresAt.Equal(target.ExpiresAt) {
			return fmt.Errorf("old lease %s is not the expected detected active row", target.IP)
		}
		backendExpiry, present := locations[target.IP.Unmap()][target.Backend]
		if !present || !expiryMatches(backendExpiry, target.ExpiresAt) {
			return fmt.Errorf("old lease %s is absent or has a different expiry in backend %q", target.IP, target.Backend)
		}
		for backend := range locations[target.IP.Unmap()] {
			if backend != target.Backend {
				return fmt.Errorf("old lease %s exists in multiple managed backends", target.IP)
			}
		}
		return nil
	}
	for _, target := range rewrite.Add {
		if err := claim(target.IP, "add"); err != nil {
			return err
		}
		if err := validateNew(target); err != nil {
			return err
		}
	}
	for _, replacement := range rewrite.Replace {
		if err := claim(replacement.Old.IP, "replace"); err != nil {
			return err
		}
		if err := validateOld(replacement.Old); err != nil {
			return err
		}
		if err := validateRewriteTarget(replacement.New, rewrite.AsOf); err != nil {
			return err
		}
		if replacement.Old.IP.Unmap() != replacement.New.IP.Unmap() {
			return fmt.Errorf("replacement must retain the same IP")
		}
		if err := router.ValidateBackendForRule(replacement.New.RuleID, replacement.New.Backend); err != nil {
			return err
		}
		for backend, expiry := range locations[replacement.New.IP.Unmap()] {
			if backend != replacement.Old.Backend && (backend != replacement.New.Backend || !expiryMatches(expiry, replacement.New.ExpiresAt)) {
				return fmt.Errorf("replacement target %s has ambiguous managed backend state", replacement.New.IP)
			}
		}
	}
	for _, target := range rewrite.Release {
		if err := claim(target.IP, "release"); err != nil {
			return err
		}
		if err := validateOld(target); err != nil {
			return err
		}
	}
	return nil
}

func validateRewriteTarget(target storage.FirewallLeaseTarget, asOf time.Time) error {
	if !target.IP.IsValid() || target.IP.Zone() != "" || target.RuleID == "" || target.ActionID == "" || target.Backend == "" || target.StartedAt.IsZero() || !target.ExpiresAt.After(target.StartedAt) || !target.ExpiresAt.After(asOf) {
		return fmt.Errorf("invalid firewall rewrite target")
	}
	return nil
}

func indexBackendBlocks(snapshots map[string][]action.ManagedBlock) (map[netip.Addr]map[string]time.Time, error) {
	result := make(map[netip.Addr]map[string]time.Time)
	for backend, blocks := range snapshots {
		for _, block := range blocks {
			if !block.IP.IsValid() || block.IP.Zone() != "" {
				return nil, fmt.Errorf("backend %q returned invalid managed IP", backend)
			}
			ip := block.IP.Unmap()
			if result[ip] == nil {
				result[ip] = make(map[string]time.Time)
			}
			if _, duplicate := result[ip][backend]; duplicate {
				return nil, fmt.Errorf("backend %q returned duplicate managed IP %s", backend, ip)
			}
			result[ip][backend] = block.ExpiresAt
		}
	}
	return result, nil
}

func backendLeaseMatches(ctx context.Context, router action.Router, target storage.FirewallLeaseTarget) bool {
	snapshot, err := router.ReadManagedBlocksByBackend(ctx)
	if err != nil {
		return false
	}
	for _, block := range snapshot[target.Backend] {
		if block.IP.Unmap() == target.IP.Unmap() && expiryMatches(block.ExpiresAt, target.ExpiresAt) {
			return true
		}
	}
	return false
}

func expiryMatches(actual, expected time.Time) bool {
	delta := actual.Sub(expected)
	if delta < 0 {
		delta = -delta
	}
	return delta < time.Second
}

func sameRewriteRows(left, right []storage.BlockRow) bool {
	if len(left) != len(right) {
		return false
	}
	canonical := func(rows []storage.BlockRow) []storage.BlockRow {
		copyRows := append([]storage.BlockRow(nil), rows...)
		sort.Slice(copyRows, func(i, j int) bool { return copyRows[i].IP.Unmap().Less(copyRows[j].IP.Unmap()) })
		return copyRows
	}
	a, b := canonical(left), canonical(right)
	for i := range a {
		if a[i].IP.Unmap() != b[i].IP.Unmap() || a[i].RuleID != b[i].RuleID || a[i].Origin != b[i].Origin || !a[i].StartedAt.Equal(b[i].StartedAt) || !a[i].ExpiresAt.Equal(b[i].ExpiresAt) {
			return false
		}
	}
	return true
}
