package storage

import (
	"context"
	"net/netip"
	"path/filepath"
	"sync"
	"testing"
	"time"
)

func TestActiveBlockRecordsAreReadableAndExpiredRowsCanBePruned(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state.sqlite")
	store, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()

	now := time.Date(2026, time.October, 9, 10, 0, 0, 0, time.UTC)
	ip := netip.MustParseAddr("203.0.113.42")
	if err := store.RecordBlock(context.Background(), ip, "homepage", now, now.Add(time.Minute)); err != nil {
		t.Fatal(err)
	}
	reader, err := OpenReader(path)
	if err != nil {
		t.Fatal(err)
	}
	defer reader.Close()

	rows, err := reader.ActiveBlocks(context.Background(), now.Add(30*time.Second), 10)
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) != 1 || rows[0].IP != ip || rows[0].RuleID != "homepage" || !rows[0].StartedAt.Equal(now) || !rows[0].ExpiresAt.Equal(now.Add(time.Minute)) {
		t.Fatalf("active blocks = %+v", rows)
	}
	rows, err = reader.ActiveBlocks(context.Background(), now.Add(time.Minute), 10)
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) != 0 {
		t.Fatalf("expired block still visible: %+v", rows)
	}
	if err := store.PruneExpiredBlocks(context.Background(), now.Add(time.Minute)); err != nil {
		t.Fatal(err)
	}
}

func TestActiveBlocksInfersManualOriginFromExactLiveHistory(t *testing.T) {
	store, err := Open(filepath.Join(t.TempDir(), "manual-origins.sqlite"))
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	ctx := context.Background()
	now := time.Now().UTC().Truncate(time.Millisecond)
	manualIP := netip.MustParseAddr("192.0.2.10")
	configuredManualIP := netip.MustParseAddr("192.0.2.11")
	nonmatchingIP := netip.MustParseAddr("192.0.2.12")
	if err := store.RecordBlockWithAction(ctx, manualIP, "manual-rule", "manual", now, now.Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	if err := store.RecordBlockWithActionForDetection(ctx, configuredManualIP, "manual", "manual", now, now.Add(time.Hour), 42); err != nil {
		t.Fatal(err)
	}
	if err := store.RecordBlockWithAction(ctx, nonmatchingIP, "manual-rule", "manual", now, now.Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	if _, err := store.db.ExecContext(ctx, `UPDATE active_blocks SET expires_at_unix_ms=expires_at_unix_ms+1 WHERE ip=?`, nonmatchingIP.String()); err != nil {
		t.Fatal(err)
	}

	rows, err := store.UnexpiredBlocks(ctx, now)
	if err != nil {
		t.Fatal(err)
	}
	origins := make(map[netip.Addr]string, len(rows))
	for _, row := range rows {
		origins[row.IP] = row.Origin
	}
	if origins[manualIP] != "manual" {
		t.Fatalf("current manual write origin = %q; rows=%+v", origins[manualIP], rows)
	}
	if origins[configuredManualIP] != "detected" {
		t.Fatalf("detected row with action ID manual was misclassified: %+v", rows)
	}
	if origins[nonmatchingIP] != "detected" {
		t.Fatalf("nonmatching manual history was inferred: %+v", rows)
	}
}

func TestNFTMigrationStateAndCompletionAreTransactional(t *testing.T) {
	store, err := Open(filepath.Join(t.TempDir(), "migration.sqlite"))
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	ctx := context.Background()
	if state, err := store.NFTMigrationState(ctx); err != nil || state != "" {
		t.Fatalf("initial state=%q err=%v", state, err)
	}
	now := time.Now().UTC()
	if err := store.RecordBlock(ctx, netip.MustParseAddr("192.0.2.10"), "home", now, now.Add(time.Minute)); err != nil {
		t.Fatal(err)
	}
	if err := store.MarkNFTMigrationPending(ctx); err != nil {
		t.Fatal(err)
	}
	if state, err := store.NFTMigrationState(ctx); err != nil || state != "firewall_pending" {
		t.Fatalf("pending state=%q err=%v", state, err)
	}
	removed, err := store.CompleteNFTMigration(ctx)
	if err != nil || removed != 1 {
		t.Fatalf("removed=%d err=%v", removed, err)
	}
	if state, err := store.NFTMigrationState(ctx); err != nil || state != "complete" {
		t.Fatalf("complete state=%q err=%v", state, err)
	}
	if blocks, err := store.UnexpiredBlocks(ctx, now); err != nil || len(blocks) != 0 {
		t.Fatalf("blocks=%v err=%v", blocks, err)
	}
	if removed, err := store.CompleteNFTMigration(ctx); err != nil || removed != 0 {
		t.Fatalf("idempotent removed=%d err=%v", removed, err)
	}
}

func TestRecordBlockRejectsInvalidLease(t *testing.T) {
	store, err := Open(filepath.Join(t.TempDir(), "state.sqlite"))
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	if err := store.RecordBlock(context.Background(), netip.Addr{}, "homepage", time.Now(), time.Now().Add(time.Minute)); err == nil {
		t.Fatal("invalid IP was accepted")
	}
}

func TestRecordBlockMarksFirewallImportAsDetected(t *testing.T) {
	store, err := Open(filepath.Join(t.TempDir(), "state.sqlite"))
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	ctx := context.Background()
	now := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	ip := netip.MustParseAddr("192.0.2.10")
	if _, _, err := store.ReconcileFirewallBlocks(ctx, now, []FirewallBlock{{IP: ip, ExpiresAt: now.Add(time.Minute)}}); err != nil {
		t.Fatal(err)
	}
	if err := store.RecordBlock(ctx, ip, "rate-limit", now, now.Add(2*time.Minute)); err != nil {
		t.Fatal(err)
	}
	blocks, err := store.UnexpiredBlocks(ctx, now)
	if err != nil {
		t.Fatal(err)
	}
	if len(blocks) != 1 || blocks[0].Origin != "detected" || blocks[0].RuleID != "rate-limit" {
		t.Fatalf("blocks = %+v, want detected record", blocks)
	}
}

func TestBlockHistorySurvivesExpiryAndSeparatesObservation(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state.sqlite")
	store, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	ctx := context.Background()
	now := time.Date(2026, 11, 30, 12, 0, 0, 0, time.UTC)
	if err := store.RecordObservedBlock(ctx, netip.MustParseAddr("192.0.2.20"), "observe", now, now.Add(time.Minute)); err != nil {
		t.Fatal(err)
	}
	if err := store.RecordBlock(ctx, netip.MustParseAddr("192.0.2.21"), "firewall", now, now.Add(time.Minute)); err != nil {
		t.Fatal(err)
	}
	if err := store.PruneExpiredBlocks(ctx, now.Add(time.Minute)); err != nil {
		t.Fatal(err)
	}
	reader, err := OpenReader(path)
	if err != nil {
		t.Fatal(err)
	}
	defer reader.Close()
	dashboard, err := reader.Dashboard(ctx, now.Add(-time.Hour), now.Add(time.Hour), 0, 100)
	if err != nil {
		t.Fatal(err)
	}
	if len(dashboard.Blocks) != 2 || dashboard.Blocks[0].Action != "block" || dashboard.Blocks[1].Action != "dry_run" || dashboard.Blocks[0].Active || dashboard.Blocks[1].Active {
		t.Fatalf("history = %+v", dashboard.Blocks)
	}
}

func TestRecordVoidDedupeFirstRepeatExactExpiryAndHistoryExclusion(t *testing.T) {
	path := filepath.Join(t.TempDir(), "void.sqlite")
	store, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	ctx := context.Background()
	now := time.Date(2026, 12, 16, 10, 0, 0, 123_000_000, time.UTC)
	ip := netip.MustParseAddr("192.0.2.90")
	inserted, err := store.RecordVoidDedupe(ctx, ip, "rule-a", now, time.Second, 41)
	if err != nil || !inserted {
		t.Fatalf("first void record inserted=%v err=%v", inserted, err)
	}
	inserted, err = store.RecordVoidDedupe(ctx, ip, "rule-a", now.Add(500*time.Millisecond), time.Second, 42)
	if err != nil || inserted {
		t.Fatalf("repeat void record inserted=%v err=%v, want suppressed", inserted, err)
	}
	var startedMS, expiresMS, detectionID int64
	if err := store.db.QueryRow(`SELECT started_at_unix_ms,expires_at_unix_ms,detection_id FROM block_history WHERE rule_id='rule-a' AND ip=? AND action='void'`, ip.String()).Scan(&startedMS, &expiresMS, &detectionID); err != nil {
		t.Fatal(err)
	}
	if startedMS != now.UnixMilli() || expiresMS != now.Add(time.Second).UnixMilli() || detectionID != 41 {
		t.Fatalf("stored void record=%d/%d/%d, want %d/%d/41", startedMS, expiresMS, detectionID, now.UnixMilli(), now.Add(time.Second).UnixMilli())
	}
	inserted, err = store.RecordVoidDedupe(ctx, ip, "rule-a", now.Add(time.Second), time.Second, 43)
	if err != nil || !inserted {
		t.Fatalf("exact-expiry void record inserted=%v err=%v, want inserted", inserted, err)
	}
	otherIP := netip.MustParseAddr("192.0.2.91")
	if _, err := store.db.ExecContext(ctx, `INSERT INTO block_history(ip,rule_id,action,started_at_unix_ms,expires_at_unix_ms,history_import_id,history_detection_id)
		VALUES(?,?, 'void', ?, ?, 'archived-import', 1)`, otherIP.String(), "rule-a", now.UnixMilli(), now.Add(time.Minute).UnixMilli()); err != nil {
		t.Fatal(err)
	}
	inserted, err = store.RecordVoidDedupe(ctx, otherIP, "rule-a", now.Add(100*time.Millisecond), time.Second, 44)
	if err != nil || !inserted {
		t.Fatalf("historical void row suppressed live insert=%v err=%v", !inserted, err)
	}
	if err := store.RecordObservedBlock(ctx, ip, "rule-a", now.Add(2*time.Second), now.Add(3*time.Second)); err != nil {
		t.Fatal(err)
	}
	inserted, err = store.RecordVoidDedupe(ctx, ip, "rule-a", now.Add(2*time.Second), time.Second, 45)
	if err != nil || !inserted {
		t.Fatalf("legacy dry_run row suppressed void insert=%v err=%v", !inserted, err)
	}
}

func TestRecordVoidDedupeConcurrentCallersInsertOnce(t *testing.T) {
	path := filepath.Join(t.TempDir(), "void-concurrent.sqlite")
	const callers = 8
	stores := make([]*Store, 0, callers)
	for i := 0; i < callers; i++ {
		store, err := Open(path)
		if err != nil {
			for _, opened := range stores {
				opened.Close()
			}
			t.Fatal(err)
		}
		stores = append(stores, store)
	}
	defer func() {
		for _, store := range stores {
			store.Close()
		}
	}()

	now := time.Date(2026, 12, 16, 10, 0, 0, 0, time.UTC)
	ip := netip.MustParseAddr("198.51.100.12")
	start := make(chan struct{})
	results := make(chan bool, callers)
	errors := make(chan error, callers)
	var wait sync.WaitGroup
	for _, store := range stores {
		wait.Add(1)
		go func(store *Store) {
			defer wait.Done()
			<-start
			inserted, err := store.RecordVoidDedupe(context.Background(), ip, "concurrent-rule", now, time.Minute, 0)
			results <- inserted
			errors <- err
		}(store)
	}
	close(start)
	wait.Wait()
	close(results)
	close(errors)
	insertedCount := 0
	for inserted := range results {
		if inserted {
			insertedCount++
		}
	}
	for err := range errors {
		if err != nil {
			t.Fatal(err)
		}
	}
	if insertedCount != 1 {
		t.Fatalf("concurrent insert count = %d, want 1", insertedCount)
	}
	var rows int
	if err := stores[0].db.QueryRow(`SELECT COUNT(*) FROM block_history WHERE action='void' AND history_import_id IS NULL AND rule_id='concurrent-rule' AND ip=?`, ip.String()).Scan(&rows); err != nil {
		t.Fatal(err)
	}
	if rows != 1 {
		t.Fatalf("live void rows = %d, want 1", rows)
	}
}

func TestRecordVoidDedupeRejectsInvalidInput(t *testing.T) {
	store, err := Open(filepath.Join(t.TempDir(), "void-invalid.sqlite"))
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	for _, tc := range []struct {
		name        string
		ip          netip.Addr
		ruleID      string
		ttl         time.Duration
		detectionID int64
	}{
		{name: "invalid IP", ruleID: "r", ttl: time.Second},
		{name: "empty rule", ip: netip.MustParseAddr("192.0.2.1"), ttl: time.Second},
		{name: "zero TTL", ip: netip.MustParseAddr("192.0.2.1"), ruleID: "r"},
		{name: "negative detection", ip: netip.MustParseAddr("192.0.2.1"), ruleID: "r", ttl: time.Second, detectionID: -1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := store.RecordVoidDedupe(context.Background(), tc.ip, tc.ruleID, time.Now(), tc.ttl, tc.detectionID); err == nil {
				t.Fatal("invalid void dedupe input was accepted")
			}
		})
	}
	if _, err := store.RecordVoidDedupe(context.Background(), netip.MustParseAddr("192.0.2.1"), "r", time.Now(), time.Nanosecond, 0); err == nil {
		t.Fatal("sub-millisecond TTL was silently rounded into a lease")
	}
}

func TestDashboardMarksOnlyCurrentLeasesActive(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state.sqlite")
	store, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	ctx := context.Background()
	now := time.Now().UTC().Truncate(time.Millisecond)
	activeIP := netip.MustParseAddr("192.0.2.31")
	releasedIP := netip.MustParseAddr("192.0.2.32")
	if err := store.RecordBlock(ctx, activeIP, "firewall", now, now.Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	if err := store.RecordBlock(ctx, releasedIP, "firewall", now, now.Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	if err := store.DeleteBlock(ctx, releasedIP); err != nil {
		t.Fatal(err)
	}
	reader, err := OpenReader(path)
	if err != nil {
		t.Fatal(err)
	}
	defer reader.Close()
	dashboard, err := reader.Dashboard(ctx, now.Add(-time.Hour), now.Add(time.Hour), 0, 100)
	if err != nil {
		t.Fatal(err)
	}
	if len(dashboard.Blocks) != 2 {
		t.Fatalf("blocks = %+v", dashboard.Blocks)
	}
	active := map[string]bool{}
	for _, block := range dashboard.Blocks {
		active[block.IP] = block.Active
	}
	if !active[activeIP.String()] || active[releasedIP.String()] {
		t.Fatalf("active flags = %+v", active)
	}
}

func TestDashboardMatchesFirewallAndChallengeLeasesExactly(t *testing.T) {
	path := filepath.Join(t.TempDir(), "dashboard-leases.sqlite")
	store, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	ctx := context.Background()
	now := time.Now().UTC().Truncate(time.Millisecond)
	expires := now.Add(time.Hour)

	firewallIP := netip.MustParseAddr("192.0.2.41")
	if err := store.RecordBlock(ctx, firewallIP, "firewall-rule", now, expires); err != nil {
		t.Fatal(err)
	}
	if _, err := store.db.Exec(`UPDATE active_blocks SET expires_at_unix_ms=expires_at_unix_ms+1 WHERE ip=?`, firewallIP.String()); err != nil {
		t.Fatal(err)
	}

	challengeIP := netip.MustParseAddr("192.0.2.42")
	challenge := SoftBlockLease{SiteID: "site", RuleID: "challenge-rule", SourceID: "access", IP: challengeIP, CreatedAt: now, ExpiresAt: expires}
	if err := store.CreateSoftBlockLease(ctx, challenge); err != nil {
		t.Fatal(err)
	}
	// These observation rows deliberately share the challenge identity. They
	// must stay inactive even though the corresponding challenge lease is live.
	for _, action := range []string{"void", "dry_run"} {
		if _, err := store.db.Exec(`INSERT INTO block_history(ip,rule_id,action,started_at_unix_ms,expires_at_unix_ms) VALUES(?,?,?,?,?)`, challengeIP.String(), challenge.RuleID, action, now.UnixMilli(), expires.UnixMilli()); err != nil {
			t.Fatal(err)
		}
	}

	canonicalChallengeIP := netip.MustParseAddr("192.0.2.43")
	canonicalChallenge := SoftBlockLease{SiteID: "site", RuleID: "canonical-challenge", SourceID: "access", IP: canonicalChallengeIP, CreatedAt: now, ExpiresAt: expires}
	if err := store.CreateSoftBlockLease(ctx, canonicalChallenge); err != nil {
		t.Fatal(err)
	}
	if _, err := store.db.Exec(`INSERT INTO block_history(ip,rule_id,action,started_at_unix_ms,expires_at_unix_ms) VALUES(?,?,?,?,?)`, canonicalChallengeIP.String(), canonicalChallenge.RuleID, "challenge", now.UnixMilli(), expires.UnixMilli()); err != nil {
		t.Fatal(err)
	}

	mismatchedIP := netip.MustParseAddr("192.0.2.44")
	mismatched := SoftBlockLease{SiteID: "site", RuleID: "mismatch-rule", SourceID: "access", IP: mismatchedIP, CreatedAt: now, ExpiresAt: expires}
	if err := store.CreateSoftBlockLease(ctx, mismatched); err != nil {
		t.Fatal(err)
	}
	if _, err := store.db.Exec(`UPDATE soft_block_decisions SET expires_at_unix_ms=expires_at_unix_ms+1 WHERE ip=?`, mismatchedIP.String()); err != nil {
		t.Fatal(err)
	}

	releasedIP := netip.MustParseAddr("192.0.2.45")
	released := SoftBlockLease{SiteID: "site", RuleID: "released-rule", SourceID: "access", IP: releasedIP, CreatedAt: now, ExpiresAt: expires}
	if err := store.CreateSoftBlockLease(ctx, released); err != nil {
		t.Fatal(err)
	}
	if _, err := store.db.Exec(`DELETE FROM soft_block_decisions WHERE ip=?`, releasedIP.String()); err != nil {
		t.Fatal(err)
	}
	otherRule := released
	otherRule.RuleID = "other-rule"
	if err := store.CreateSoftBlockLease(ctx, otherRule); err != nil {
		t.Fatal(err)
	}

	createdMismatchIP := netip.MustParseAddr("192.0.2.46")
	createdMismatch := SoftBlockLease{SiteID: "site", RuleID: "created-mismatch-rule", SourceID: "access", IP: createdMismatchIP, CreatedAt: now, ExpiresAt: expires}
	if err := store.CreateSoftBlockLease(ctx, createdMismatch); err != nil {
		t.Fatal(err)
	}
	if _, err := store.db.Exec(`UPDATE soft_block_decisions SET created_at_unix_ms=created_at_unix_ms+1 WHERE ip=?`, createdMismatchIP.String()); err != nil {
		t.Fatal(err)
	}

	reader, err := OpenReader(path)
	if err != nil {
		t.Fatal(err)
	}
	defer reader.Close()
	dashboard, err := reader.Dashboard(ctx, now.Add(-time.Hour), expires.Add(time.Hour), 0, 100)
	if err != nil {
		t.Fatal(err)
	}
	activeByActionAndIP := map[string]bool{}
	for _, block := range dashboard.Blocks {
		activeByActionAndIP[block.Action+"/"+block.Rule+"/"+block.IP] = block.Active
	}
	want := map[string]bool{
		"block/firewall-rule/" + firewallIP.String():                      true, // a renewed firewall lease remains active by rule/IP/start
		"soft_block/challenge-rule/" + challengeIP.String():               true,
		"void/challenge-rule/" + challengeIP.String():                     false,
		"dry_run/challenge-rule/" + challengeIP.String():                  false,
		"soft_block/canonical-challenge/" + canonicalChallengeIP.String(): true,
		"challenge/canonical-challenge/" + canonicalChallengeIP.String():  true,
		"soft_block/mismatch-rule/" + mismatchedIP.String():               false,
		"soft_block/released-rule/" + releasedIP.String():                 false,
		"soft_block/other-rule/" + releasedIP.String():                    true,
		"soft_block/created-mismatch-rule/" + createdMismatchIP.String():  false,
	}
	for key, expected := range want {
		if got, ok := activeByActionAndIP[key]; !ok || got != expected {
			t.Errorf("active[%q] = %v (present %v), want %v; all=%+v", key, got, ok, expected, dashboard.Blocks)
		}
	}
}
