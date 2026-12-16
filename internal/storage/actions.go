package storage

import (
	"context"
	"database/sql"
	"fmt"
	"net/netip"
	"time"
)

type ActiveActionType string

const (
	ActiveActionVoid      ActiveActionType = "void"
	ActiveActionChallenge ActiveActionType = "challenge"
	ActiveActionFirewall  ActiveActionType = "firewall"
)

// ActiveAction is one scoped lease in the target action table. The legacy
// active_blocks and soft-block APIs remain separate until their migration.
type ActiveAction struct {
	Type      ActiveActionType
	Backend   string
	SiteID    string
	RuleID    string
	SourceID  string
	IP        netip.Addr
	CreatedAt time.Time
	ExpiresAt time.Time
	Origin    string
}

type ActiveActionKey struct {
	Type    ActiveActionType
	Backend string
	SiteID  string
	RuleID  string
	IP      netip.Addr
}

type ActionLifecycleEvent struct {
	Type               string
	Reason             string
	At                 time.Time
	DetectionID        int64
	HistoryImportID    string
	HistoryDetectionID int64
}

type ActionHistoryRecord struct {
	ID                 int64
	IP                 netip.Addr
	Action             ActiveActionType
	Backend            string
	RuleID             string
	EventType          string
	Reason             string
	SiteID             string
	SourceID           string
	StartedAt          time.Time
	At                 time.Time
	ExpiresAt          time.Time
	DetectionID        int64
	HistoryImportID    string
	HistoryDetectionID int64
}

// RecordActiveAction atomically upserts one target lease and appends its
// lifecycle event. It intentionally targets the post-migration active_blocks
// and block_history columns and is not called by current 0.8/0.9 runtime paths.
func (store *Store) RecordActiveAction(ctx context.Context, action ActiveAction, event ActionLifecycleEvent) error {
	if err := validateActiveAction(action); err != nil {
		return err
	}
	if err := validateLifecycleEvent(event); err != nil {
		return err
	}
	action.IP = action.IP.Unmap()
	if action.Origin == "" {
		action.Origin = "detected"
	}
	tx, err := store.db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("begin active action write: %w", err)
	}
	defer tx.Rollback()
	_, err = tx.ExecContext(ctx, `INSERT INTO active_blocks(
		action_type,backend,site_id,rule_id,source_id,ip,created_at_unix_ms,expires_at_unix_ms,origin
	) VALUES(?,?,?,?,?,?,?,?,?)
	ON CONFLICT(action_type,backend,site_id,rule_id,ip) DO UPDATE SET
		source_id=excluded.source_id,created_at_unix_ms=excluded.created_at_unix_ms,
		expires_at_unix_ms=excluded.expires_at_unix_ms,origin=excluded.origin`,
		string(action.Type), action.Backend, action.SiteID, action.RuleID, action.SourceID,
		action.IP.String(), action.CreatedAt.UnixMilli(), action.ExpiresAt.UnixMilli(), action.Origin)
	if err != nil {
		return fmt.Errorf("upsert scoped active action: %w", err)
	}
	if err := insertActionHistory(ctx, tx, action, event); err != nil {
		return err
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("commit active action write: %w", err)
	}
	return nil
}

// DeleteActiveAction removes only the requested action scope and appends a
// lifecycle row in the same transaction. removeFirewall is true only for a
// deleted firewall lease when no other unexpired lease for the same backend
// and IP remains. Challenge and void rows never keep a firewall element alive.
func (store *Store) DeleteActiveAction(ctx context.Context, key ActiveActionKey, event ActionLifecycleEvent) (deleted, removeFirewall bool, err error) {
	if err := validateActiveActionKey(key); err != nil {
		return false, false, err
	}
	if err := validateLifecycleEvent(event); err != nil {
		return false, false, err
	}
	key.IP = key.IP.Unmap()
	tx, err := store.db.BeginTx(ctx, nil)
	if err != nil {
		return false, false, fmt.Errorf("begin active action deletion: %w", err)
	}
	defer tx.Rollback()
	var action ActiveAction
	var ip string
	var createdAt, expiresAt int64
	err = tx.QueryRowContext(ctx, `SELECT action_type,backend,site_id,rule_id,source_id,ip,created_at_unix_ms,expires_at_unix_ms,origin
		FROM active_blocks WHERE action_type=? AND backend=? AND site_id=? AND rule_id=? AND ip=?`,
		string(key.Type), key.Backend, key.SiteID, key.RuleID, key.IP.String()).Scan(
		&action.Type, &action.Backend, &action.SiteID, &action.RuleID, &action.SourceID, &ip, &createdAt, &expiresAt, &action.Origin)
	if err == sql.ErrNoRows {
		if commitErr := tx.Commit(); commitErr != nil {
			return false, false, commitErr
		}
		return false, false, nil
	}
	if err != nil {
		return false, false, fmt.Errorf("read scoped active action: %w", err)
	}
	action.IP, err = netip.ParseAddr(ip)
	if err != nil {
		return false, false, fmt.Errorf("parse scoped active action IP %q: %w", ip, err)
	}
	action.CreatedAt = time.UnixMilli(createdAt).UTC()
	action.ExpiresAt = time.UnixMilli(expiresAt).UTC()
	if _, err := tx.ExecContext(ctx, `DELETE FROM active_blocks WHERE action_type=? AND backend=? AND site_id=? AND rule_id=? AND ip=?`,
		string(key.Type), key.Backend, key.SiteID, key.RuleID, key.IP.String()); err != nil {
		return false, false, fmt.Errorf("delete scoped active action: %w", err)
	}
	if err := insertActionHistory(ctx, tx, action, event); err != nil {
		return false, false, err
	}
	if key.Type == ActiveActionFirewall {
		var remaining int
		if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM active_blocks WHERE action_type='firewall' AND backend=? AND ip=? AND expires_at_unix_ms>?`, key.Backend, key.IP.String(), event.At.UnixMilli()).Scan(&remaining); err != nil {
			return false, false, fmt.Errorf("check remaining firewall leases: %w", err)
		}
		removeFirewall = remaining == 0
	}
	if err := tx.Commit(); err != nil {
		return false, false, fmt.Errorf("commit active action deletion: %w", err)
	}
	return true, removeFirewall, nil
}

// ActiveActions returns only the requested action type. This prevents a
// firewall restore consumer from accidentally restoring challenge leases.
func (reader *Reader) ActiveActions(ctx context.Context, actionType ActiveActionType, now time.Time, limit int) ([]ActiveAction, error) {
	if err := validateActionType(actionType); err != nil {
		return nil, err
	}
	if limit < 1 || limit > 1000 {
		return nil, fmt.Errorf("limit must be between 1 and 1000")
	}
	rows, err := reader.db.QueryContext(ctx, `SELECT action_type,backend,site_id,rule_id,source_id,ip,created_at_unix_ms,expires_at_unix_ms,origin
		FROM active_blocks WHERE action_type=? AND expires_at_unix_ms>? ORDER BY expires_at_unix_ms DESC,backend,site_id,rule_id,ip LIMIT ?`,
		string(actionType), now.UnixMilli(), limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	result := make([]ActiveAction, 0)
	for rows.Next() {
		var action ActiveAction
		var ip string
		var createdAt, expiresAt int64
		if err := rows.Scan(&action.Type, &action.Backend, &action.SiteID, &action.RuleID, &action.SourceID, &ip, &createdAt, &expiresAt, &action.Origin); err != nil {
			return nil, err
		}
		action.IP, err = netip.ParseAddr(ip)
		if err != nil {
			return nil, fmt.Errorf("parse active action IP %q: %w", ip, err)
		}
		action.IP = action.IP.Unmap()
		action.CreatedAt = time.UnixMilli(createdAt).UTC()
		action.ExpiresAt = time.UnixMilli(expiresAt).UTC()
		result = append(result, action)
	}
	return result, rows.Err()
}

func (reader *Reader) ActionHistory(ctx context.Context, key ActiveActionKey, limit int) ([]ActionHistoryRecord, error) {
	if err := validateActiveActionKey(key); err != nil {
		return nil, err
	}
	if limit < 1 || limit > 1000 {
		return nil, fmt.Errorf("limit must be between 1 and 1000")
	}
	key.IP = key.IP.Unmap()
	rows, err := reader.db.QueryContext(ctx, `SELECT id,ip,action,backend,rule_id,event_type,reason,site_id,source_id,started_at_unix_ms,at_unix_ms,expires_at_unix_ms,
		COALESCE(detection_id,0),COALESCE(history_import_id,''),COALESCE(history_detection_id,0)
		FROM block_history WHERE action=? AND backend=? AND rule_id=? AND site_id=? AND ip=? ORDER BY id DESC LIMIT ?`,
		string(key.Type), key.Backend, key.RuleID, key.SiteID, key.IP.String(), limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	result := make([]ActionHistoryRecord, 0)
	for rows.Next() {
		var record ActionHistoryRecord
		var ip string
		var started, at, expires int64
		if err := rows.Scan(&record.ID, &ip, &record.Action, &record.Backend, &record.RuleID, &record.EventType, &record.Reason, &record.SiteID, &record.SourceID, &started, &at, &expires,
			&record.DetectionID, &record.HistoryImportID, &record.HistoryDetectionID); err != nil {
			return nil, err
		}
		record.IP, err = netip.ParseAddr(ip)
		if err != nil {
			return nil, fmt.Errorf("parse action history IP %q: %w", ip, err)
		}
		record.IP = record.IP.Unmap()
		record.StartedAt, record.At, record.ExpiresAt = time.UnixMilli(started).UTC(), time.UnixMilli(at).UTC(), time.UnixMilli(expires).UTC()
		result = append(result, record)
	}
	return result, rows.Err()
}

func insertActionHistory(ctx context.Context, tx *sql.Tx, action ActiveAction, event ActionLifecycleEvent) error {
	var detectionID any
	if event.DetectionID > 0 {
		detectionID = event.DetectionID
	}
	var importID any
	if event.HistoryImportID != "" {
		importID = event.HistoryImportID
	}
	var historyDetectionID any
	if event.HistoryDetectionID > 0 {
		historyDetectionID = event.HistoryDetectionID
	}
	_, err := tx.ExecContext(ctx, `INSERT INTO block_history(
		ip,rule_id,action,backend,started_at_unix_ms,at_unix_ms,expires_at_unix_ms,detection_id,history_import_id,history_detection_id,
		event_type,reason,site_id,source_id
	) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?)`, action.IP.String(), action.RuleID, string(action.Type), action.Backend, action.CreatedAt.UnixMilli(), event.At.UnixMilli(), action.ExpiresAt.UnixMilli(),
		detectionID, importID, historyDetectionID, event.Type, event.Reason, action.SiteID, action.SourceID)
	if err != nil {
		return fmt.Errorf("append action history event: %w", err)
	}
	return nil
}

func validateActiveAction(action ActiveAction) error {
	key := ActiveActionKey{Type: action.Type, Backend: action.Backend, SiteID: action.SiteID, RuleID: action.RuleID, IP: action.IP}
	if err := validateActiveActionKey(key); err != nil {
		return err
	}
	if action.SourceID == "" || action.CreatedAt.IsZero() || !action.ExpiresAt.After(action.CreatedAt) {
		return fmt.Errorf("active action requires source ID and ordered created/expiry times")
	}
	if action.Origin != "" && action.Origin != "detected" && action.Origin != "external" {
		return fmt.Errorf("active action origin must be detected or external")
	}
	if action.Origin == "external" && action.Type != ActiveActionFirewall {
		return fmt.Errorf("external origin is only valid for firewall actions")
	}
	return nil
}

func validateActiveActionKey(key ActiveActionKey) error {
	if err := validateActionType(key.Type); err != nil {
		return err
	}
	if key.RuleID == "" || !key.IP.IsValid() || key.IP.Zone() != "" {
		return fmt.Errorf("active action key requires rule ID and valid unzoned IP")
	}
	switch key.Type {
	case ActiveActionFirewall:
		if (key.Backend != "nftables" && key.Backend != "iptables") || key.SiteID != "" {
			return fmt.Errorf("firewall action key requires nftables or iptables backend and no site ID")
		}
	case ActiveActionChallenge:
		if key.Backend != "" || key.SiteID == "" {
			return fmt.Errorf("challenge action key requires site ID and no backend")
		}
	case ActiveActionVoid:
		if key.Backend != "" || key.SiteID != "" {
			return fmt.Errorf("void action key must not specify backend or site ID")
		}
	}
	return nil
}

func validateActionType(actionType ActiveActionType) error {
	switch actionType {
	case ActiveActionVoid, ActiveActionChallenge, ActiveActionFirewall:
		return nil
	default:
		return fmt.Errorf("unsupported active action type %q", actionType)
	}
}

func validateLifecycleEvent(event ActionLifecycleEvent) error {
	if event.Type == "" || event.At.IsZero() {
		return fmt.Errorf("action lifecycle event requires type and timestamp")
	}
	if event.DetectionID < 0 || event.HistoryDetectionID < 0 {
		return fmt.Errorf("action lifecycle detection IDs must not be negative")
	}
	return nil
}
