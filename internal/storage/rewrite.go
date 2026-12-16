package storage

import (
	"context"
	"database/sql"
	"fmt"
	"net/netip"
	"sort"
	"time"
)

// FirewallLeaseTarget is an exact backend-scoped firewall lease requested by
// an explicit rewrite plan. Backend and ActionID are validated by the caller;
// only IP/rule/timestamps are persisted in the current active_blocks schema.
type FirewallLeaseTarget struct {
	IP        netip.Addr
	RuleID    string
	ActionID  string
	Backend   string
	StartedAt time.Time
	ExpiresAt time.Time
}

type FirewallLeaseReplacement struct {
	Old FirewallLeaseTarget
	New FirewallLeaseTarget
}

// FirewallLeaseRewrite is a compare-and-swap update against the complete
// active row snapshot captured when the plan was reviewed.
type FirewallLeaseRewrite struct {
	AsOf            time.Time
	ExpectedCurrent []BlockRow
	Add             []FirewallLeaseTarget
	Replace         []FirewallLeaseReplacement
	Release         []FirewallLeaseTarget
}

// ApplyFirewallLeaseRewrite changes active firewall lease rows atomically.
// It deliberately does not write block_history: rewrite plans do not carry
// live detection/import provenance for a new audit row.
func (store *Store) ApplyFirewallLeaseRewrite(ctx context.Context, rewrite FirewallLeaseRewrite) error {
	if rewrite.AsOf.IsZero() {
		return fmt.Errorf("firewall rewrite requires an as-of time")
	}
	if err := validateFirewallLeaseRewrite(rewrite); err != nil {
		return err
	}
	tx, err := store.db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("begin firewall lease rewrite: %w", err)
	}
	defer tx.Rollback()
	current, err := queryActiveBlocks(ctx, tx, rewrite.AsOf, 0)
	if err != nil {
		return fmt.Errorf("read current firewall leases for rewrite: %w", err)
	}
	if !sameBlockRows(current, rewrite.ExpectedCurrent) {
		return fmt.Errorf("active firewall leases changed since rewrite plan was read")
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM active_blocks WHERE expires_at_unix_ms<=?`, rewrite.AsOf.UnixMilli()); err != nil {
		return fmt.Errorf("prune expired firewall leases before rewrite: %w", err)
	}
	currentByIP := make(map[netip.Addr]BlockRow, len(current))
	for _, row := range current {
		currentByIP[row.IP.Unmap()] = row
	}
	for _, target := range rewrite.Add {
		if _, exists := currentByIP[target.IP.Unmap()]; exists {
			return fmt.Errorf("cannot add existing firewall lease %s", target.IP)
		}
		if err := insertActiveFirewallLease(ctx, tx, target); err != nil {
			return err
		}
	}
	for _, replacement := range rewrite.Replace {
		if err := deleteExpectedFirewallLease(ctx, tx, currentByIP, replacement.Old, rewrite.AsOf); err != nil {
			return err
		}
		if err := insertActiveFirewallLease(ctx, tx, replacement.New); err != nil {
			return err
		}
	}
	for _, target := range rewrite.Release {
		if err := deleteExpectedFirewallLease(ctx, tx, currentByIP, target, rewrite.AsOf); err != nil {
			return err
		}
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("commit firewall lease rewrite: %w", err)
	}
	return nil
}

func validateFirewallLeaseRewrite(rewrite FirewallLeaseRewrite) error {
	seen := make(map[netip.Addr]string)
	validateTarget := func(target FirewallLeaseTarget, operation string) error {
		if !target.IP.IsValid() || target.IP.Zone() != "" || target.RuleID == "" || target.ActionID == "" || target.Backend == "" || target.StartedAt.IsZero() || !target.ExpiresAt.After(target.StartedAt) || !target.ExpiresAt.After(rewrite.AsOf) {
			return fmt.Errorf("invalid %s firewall lease target", operation)
		}
		return nil
	}
	claim := func(ip netip.Addr, operation string) error {
		ip = ip.Unmap()
		if old, exists := seen[ip]; exists {
			return fmt.Errorf("firewall rewrite IP %s appears in both %s and %s", ip, old, operation)
		}
		seen[ip] = operation
		return nil
	}
	for _, target := range rewrite.Add {
		if err := validateTarget(target, "add"); err != nil {
			return err
		}
		if err := claim(target.IP, "add"); err != nil {
			return err
		}
	}
	for _, replacement := range rewrite.Replace {
		if err := validateTarget(replacement.Old, "replacement old"); err != nil {
			return err
		}
		if err := validateTarget(replacement.New, "replacement new"); err != nil {
			return err
		}
		if replacement.Old.IP.Unmap() != replacement.New.IP.Unmap() {
			return fmt.Errorf("firewall replacement must retain the same IP")
		}
		if err := claim(replacement.Old.IP, "replace"); err != nil {
			return err
		}
	}
	for _, target := range rewrite.Release {
		if err := validateTarget(target, "release"); err != nil {
			return err
		}
		if err := claim(target.IP, "release"); err != nil {
			return err
		}
	}
	return nil
}

func deleteExpectedFirewallLease(ctx context.Context, tx *sql.Tx, current map[netip.Addr]BlockRow, target FirewallLeaseTarget, asOf time.Time) error {
	row, exists := current[target.IP.Unmap()]
	if !exists || row.Origin != "detected" || row.RuleID != target.RuleID || !row.StartedAt.Equal(target.StartedAt) || !row.ExpiresAt.Equal(target.ExpiresAt) {
		return fmt.Errorf("firewall lease %s is not the expected detected lease", target.IP)
	}
	result, err := tx.ExecContext(ctx, `DELETE FROM active_blocks WHERE ip=? AND rule_id=? AND started_at_unix_ms=? AND expires_at_unix_ms>? AND expires_at_unix_ms=? AND origin='detected'`, target.IP.Unmap().String(), target.RuleID, target.StartedAt.UnixMilli(), asOf.UnixMilli(), target.ExpiresAt.UnixMilli())
	if err != nil {
		return fmt.Errorf("delete firewall lease %s: %w", target.IP, err)
	}
	changed, err := result.RowsAffected()
	if err != nil {
		return err
	}
	if changed != 1 {
		return fmt.Errorf("firewall lease %s changed during rewrite", target.IP)
	}
	return nil
}

func insertActiveFirewallLease(ctx context.Context, tx *sql.Tx, target FirewallLeaseTarget) error {
	if _, err := tx.ExecContext(ctx, `INSERT INTO active_blocks(ip,rule_id,started_at_unix_ms,expires_at_unix_ms,origin) VALUES(?,?,?,?,'detected')`, target.IP.Unmap().String(), target.RuleID, target.StartedAt.UnixMilli(), target.ExpiresAt.UnixMilli()); err != nil {
		return fmt.Errorf("insert firewall lease %s: %w", target.IP, err)
	}
	return nil
}

func sameBlockRows(left, right []BlockRow) bool {
	if len(left) != len(right) {
		return false
	}
	canonical := func(rows []BlockRow) []BlockRow {
		copyRows := append([]BlockRow(nil), rows...)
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
