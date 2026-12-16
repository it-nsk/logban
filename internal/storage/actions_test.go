package storage

import (
	"context"
	"database/sql"
	"net/netip"
	"path/filepath"
	"testing"
	"time"
)

func openTargetActionFixture(t *testing.T) (*Store, *Reader) {
	t.Helper()
	db, err := sql.Open("sqlite3", filepath.Join(t.TempDir(), "target-actions.sqlite"))
	if err != nil {
		t.Fatal(err)
	}
	db.SetMaxOpenConns(1)
	statements := []string{
		`CREATE TABLE active_blocks (
			action_type TEXT NOT NULL,
			backend TEXT NOT NULL DEFAULT '',
			site_id TEXT NOT NULL DEFAULT '',
			rule_id TEXT NOT NULL,
			source_id TEXT NOT NULL,
			ip TEXT NOT NULL,
			created_at_unix_ms INTEGER NOT NULL,
			expires_at_unix_ms INTEGER NOT NULL,
			origin TEXT NOT NULL DEFAULT 'detected',
			PRIMARY KEY(action_type,backend,site_id,rule_id,ip)
		)`,
		`CREATE TABLE block_history (
			id INTEGER PRIMARY KEY,
			ip TEXT NOT NULL,
			rule_id TEXT NOT NULL,
			action TEXT NOT NULL,
			backend TEXT NOT NULL DEFAULT '',
			started_at_unix_ms INTEGER NOT NULL,
			at_unix_ms INTEGER NOT NULL,
			expires_at_unix_ms INTEGER NOT NULL,
			history_import_id TEXT,
			history_detection_id INTEGER,
			detection_id INTEGER,
			event_type TEXT NOT NULL,
			reason TEXT NOT NULL,
			site_id TEXT NOT NULL,
			source_id TEXT NOT NULL
		)`,
	}
	for _, statement := range statements {
		if _, err := db.Exec(statement); err != nil {
			db.Close()
			t.Fatal(err)
		}
	}
	t.Cleanup(func() { _ = db.Close() })
	return &Store{db: db}, &Reader{db: db}
}

func TestTargetActiveActionsKeepScopesAndReturnFirewallRemovalDecision(t *testing.T) {
	ctx := context.Background()
	store, reader := openTargetActionFixture(t)
	now := time.Date(2026, 12, 16, 10, 0, 0, 0, time.UTC)
	ip := netip.MustParseAddr("192.0.2.80")
	challenge := ActiveAction{Type: ActiveActionChallenge, SiteID: "main", RuleID: "login", SourceID: "nginx", IP: ip, CreatedAt: now, ExpiresAt: now.Add(30 * time.Minute)}
	firewallA := ActiveAction{Type: ActiveActionFirewall, Backend: "nftables", RuleID: "login", SourceID: "nginx", IP: ip, CreatedAt: now, ExpiresAt: now.Add(5 * time.Minute)}
	firewallB := ActiveAction{Type: ActiveActionFirewall, Backend: "nftables", RuleID: "ssh", SourceID: "auth", IP: ip, CreatedAt: now, ExpiresAt: now.Add(time.Minute)}
	for index, action := range []ActiveAction{challenge, firewallA, firewallB} {
		event := ActionLifecycleEvent{Type: "created", Reason: "threshold", At: now.Add(time.Duration(index) * time.Second), DetectionID: int64(index + 1)}
		if err := store.RecordActiveAction(ctx, action, event); err != nil {
			t.Fatalf("record action %s/%s: %v", action.Type, action.RuleID, err)
		}
	}
	firewalls, err := reader.ActiveActions(ctx, ActiveActionFirewall, now, 10)
	if err != nil || len(firewalls) != 2 {
		t.Fatalf("firewall restore rows=%+v err=%v", firewalls, err)
	}
	challenges, err := reader.ActiveActions(ctx, ActiveActionChallenge, now, 10)
	if err != nil || len(challenges) != 1 || challenges[0].SiteID != "main" || challenges[0].SourceID != "nginx" {
		t.Fatalf("challenge restore rows=%+v err=%v", challenges, err)
	}
	removed, removeFirewall, err := store.DeleteActiveAction(ctx,
		ActiveActionKey{Type: ActiveActionFirewall, Backend: "nftables", RuleID: "login", IP: ip},
		ActionLifecycleEvent{Type: "revoked", Reason: "rule_removed", At: now.Add(10 * time.Second)})
	if err != nil || !removed || removeFirewall {
		t.Fatalf("first firewall deletion removed=%v removeFirewall=%v err=%v; want true/false", removed, removeFirewall, err)
	}
	remainingFirewalls, err := reader.ActiveActions(ctx, ActiveActionFirewall, now, 10)
	if err != nil || len(remainingFirewalls) != 1 || remainingFirewalls[0].RuleID != "ssh" {
		t.Fatalf("scoped firewall delete left rows=%+v err=%v", remainingFirewalls, err)
	}
	removed, removeFirewall, err = store.DeleteActiveAction(ctx,
		ActiveActionKey{Type: ActiveActionFirewall, Backend: "nftables", RuleID: "ssh", IP: ip},
		ActionLifecycleEvent{Type: "expired", Reason: "ttl", At: now.Add(2 * time.Minute)})
	if err != nil || !removed || !removeFirewall {
		t.Fatalf("last firewall deletion removed=%v removeFirewall=%v err=%v; want true/true", removed, removeFirewall, err)
	}
	challenges, err = reader.ActiveActions(ctx, ActiveActionChallenge, now, 10)
	if err != nil || len(challenges) != 1 {
		t.Fatalf("firewall deletion disturbed challenge lease: rows=%+v err=%v", challenges, err)
	}
	removed, removeFirewall, err = store.DeleteActiveAction(ctx,
		ActiveActionKey{Type: ActiveActionChallenge, SiteID: "main", RuleID: "login", IP: ip},
		ActionLifecycleEvent{Type: "revoked", Reason: "manual", At: now.Add(3 * time.Minute)})
	if err != nil || !removed || removeFirewall {
		t.Fatalf("challenge deletion removed=%v removeFirewall=%v err=%v; want true/false", removed, removeFirewall, err)
	}
}

func TestTargetActionHistoryKeepsLifecycleScopeAndProvenance(t *testing.T) {
	ctx := context.Background()
	store, reader := openTargetActionFixture(t)
	now := time.Date(2026, 12, 16, 10, 0, 0, 123000000, time.UTC)
	ip := netip.MustParseAddr("2001:db8::8")
	action := ActiveAction{Type: ActiveActionFirewall, Backend: "nftables", RuleID: "auth", SourceID: "ssh", IP: ip, CreatedAt: now, ExpiresAt: now.Add(20 * time.Minute)}
	if err := store.RecordActiveAction(ctx, action, ActionLifecycleEvent{
		Type: "created", Reason: "threshold", At: now, DetectionID: 17, HistoryImportID: "import-a", HistoryDetectionID: 29,
	}); err != nil {
		t.Fatal(err)
	}
	ipTables := action
	ipTables.Backend = "iptables"
	if err := store.RecordActiveAction(ctx, ipTables, ActionLifecycleEvent{Type: "created", Reason: "iptables", At: now.Add(time.Second)}); err != nil {
		t.Fatal(err)
	}
	key := ActiveActionKey{Type: ActiveActionFirewall, Backend: "nftables", RuleID: "auth", IP: ip}
	rows, err := reader.ActionHistory(ctx, key, 10)
	if err != nil || len(rows) != 1 {
		t.Fatalf("history rows=%+v err=%v", rows, err)
	}
	row := rows[0]
	if row.Action != ActiveActionFirewall || row.Backend != "nftables" || row.EventType != "created" || row.Reason != "threshold" || row.SiteID != "" || row.SourceID != "ssh" || row.IP != ip || !row.StartedAt.Equal(now) || !row.At.Equal(now) || !row.ExpiresAt.Equal(action.ExpiresAt) || row.DetectionID != 17 || row.HistoryImportID != "import-a" || row.HistoryDetectionID != 29 {
		t.Fatalf("serialized action history row = %+v", row)
	}
	if _, _, err := store.DeleteActiveAction(ctx, key, ActionLifecycleEvent{Type: "expired", Reason: "ttl", At: now.Add(20 * time.Minute)}); err != nil {
		t.Fatal(err)
	}
	rows, err = reader.ActionHistory(ctx, key, 10)
	expiryAt := now.Add(20 * time.Minute)
	if err != nil || len(rows) != 2 || rows[0].EventType != "expired" || rows[0].Reason != "ttl" || !rows[0].StartedAt.Equal(now) || !rows[0].At.Equal(expiryAt) || !rows[0].ExpiresAt.Equal(action.ExpiresAt) {
		t.Fatalf("lifecycle history rows=%+v err=%v", rows, err)
	}
	ipTablesHistory, err := reader.ActionHistory(ctx, ActiveActionKey{Type: ActiveActionFirewall, Backend: "iptables", RuleID: "auth", IP: ip}, 10)
	if err != nil || len(ipTablesHistory) != 1 || ipTablesHistory[0].Backend != "iptables" || ipTablesHistory[0].Reason != "iptables" {
		t.Fatalf("backend-scoped history rows=%+v err=%v", ipTablesHistory, err)
	}
}
