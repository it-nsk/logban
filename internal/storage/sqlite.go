// Package storage persists traffic summaries and rule detections in SQLite.
package storage

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/it-nsk/logban/internal/engine"
	"github.com/it-nsk/logban/internal/metrics"
	"github.com/it-nsk/logban/internal/request"
	_ "github.com/mattn/go-sqlite3"
)

type Store struct {
	db *sql.DB
}

const currentSchemaVersion = 5

func Open(path string) (*Store, error) { return open(path, 5*time.Second) }

// OpenHistoricalPublisher opens the live database for the brief final history
// publication. It tolerates an ordinary daemon write without requiring the
// daemon to stop or a separate maintenance window.
func OpenHistoricalPublisher(path string) (*Store, error) { return open(path, time.Minute) }

func open(path string, busyTimeout time.Duration) (*Store, error) {
	if !filepath.IsAbs(path) {
		return nil, fmt.Errorf("SQLite path must be absolute")
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return nil, fmt.Errorf("create SQLite directory: %w", err)
	}

	u := &url.URL{Scheme: "file", Path: filepath.Clean(path)}
	query := u.Query()
	query.Set("_busy_timeout", fmt.Sprintf("%d", busyTimeout.Milliseconds()))
	u.RawQuery = query.Encode()
	dsn := u.String()
	db, err := sql.Open("sqlite3", dsn)
	if err != nil {
		return nil, fmt.Errorf("open SQLite database: %w", err)
	}
	db.SetMaxOpenConns(1)
	db.SetMaxIdleConns(1)
	db.SetConnMaxLifetime(0)

	store := &Store{db: db}
	schemaVersion, err := store.schemaVersion(context.Background())
	if err != nil {
		db.Close()
		return nil, err
	}
	if schemaVersion > currentSchemaVersion {
		db.Close()
		return nil, fmt.Errorf("SQLite schema version %d is newer than supported version %d", schemaVersion, currentSchemaVersion)
	}
	if err := store.configure(context.Background(), busyTimeout); err != nil {
		db.Close()
		return nil, err
	}
	if err := store.createSchema(context.Background()); err != nil {
		db.Close()
		return nil, err
	}
	if schemaVersion < currentSchemaVersion {
		if _, err := db.ExecContext(context.Background(), fmt.Sprintf("PRAGMA user_version = %d", currentSchemaVersion)); err != nil {
			db.Close()
			return nil, fmt.Errorf("set SQLite schema version: %w", err)
		}
	}
	// The daemon owns the database, while the authenticated web process runs
	// in the logban supplementary group and may publish reviewed historical
	// results. Group write is required for SQLite WAL/shm creation.
	if err := os.Chmod(path, 0o660); err != nil {
		// The web publisher may be a member of the database owner's group but
		// cannot chmod a file it does not own. Accept that case only when the
		// existing mode already grants owner/group read-write and no access to
		// other users.
		info, statErr := os.Stat(path)
		if statErr != nil {
			db.Close()
			return nil, fmt.Errorf("restrict SQLite database permissions: %w", err)
		}
		mode := info.Mode().Perm()
		if mode&0o660 != 0o660 || mode&0o007 != 0 {
			db.Close()
			return nil, fmt.Errorf("restrict SQLite database permissions: %w", err)
		}
	}
	return store, nil
}

func (store *Store) schemaVersion(ctx context.Context) (int, error) {
	var version int
	if err := store.db.QueryRowContext(ctx, "PRAGMA user_version").Scan(&version); err != nil {
		return 0, fmt.Errorf("read SQLite schema version: %w", err)
	}
	return version, nil
}

func (store *Store) configure(ctx context.Context, busyTimeout time.Duration) error {
	var journalMode string
	if err := store.db.QueryRowContext(ctx, "PRAGMA journal_mode=WAL").Scan(&journalMode); err != nil {
		return fmt.Errorf("enable SQLite WAL mode: %w", err)
	}
	if journalMode != "wal" {
		return fmt.Errorf("SQLite journal mode is %q, want wal", journalMode)
	}
	for _, pragma := range []string{
		"PRAGMA synchronous=FULL",
		fmt.Sprintf("PRAGMA busy_timeout=%d", busyTimeout.Milliseconds()),
		"PRAGMA foreign_keys=ON",
	} {
		if _, err := store.db.ExecContext(ctx, pragma); err != nil {
			return fmt.Errorf("configure SQLite with %q: %w", pragma, err)
		}
	}
	return nil
}

func (store *Store) createSchema(ctx context.Context) error {
	statements := []string{
		`CREATE TABLE IF NOT EXISTS traffic_samples (
			bucket_start_unix INTEGER PRIMARY KEY,
			interval_seconds INTEGER NOT NULL CHECK (interval_seconds > 0),
			requests INTEGER NOT NULL CHECK (requests >= 0),
			matched_requests INTEGER NOT NULL CHECK (matched_requests >= 0 AND matched_requests <= requests),
			response_bytes INTEGER NOT NULL CHECK (response_bytes >= 0),
			known_response_byte_rows INTEGER NOT NULL CHECK (known_response_byte_rows >= 0 AND known_response_byte_rows <= requests)
		)`,
		`CREATE TABLE IF NOT EXISTS traffic_samples_by_source (
			source_id TEXT NOT NULL,
			bucket_start_unix INTEGER NOT NULL,
			interval_seconds INTEGER NOT NULL CHECK (interval_seconds > 0),
			requests INTEGER NOT NULL CHECK (requests >= 0),
			matched_requests INTEGER NOT NULL CHECK (matched_requests >= 0 AND matched_requests <= requests),
			response_bytes INTEGER NOT NULL CHECK (response_bytes >= 0),
			known_response_byte_rows INTEGER NOT NULL CHECK (known_response_byte_rows >= 0 AND known_response_byte_rows <= requests),
			PRIMARY KEY (source_id, bucket_start_unix)
		)`,
		`CREATE TABLE IF NOT EXISTS sample_traffic (
			bucket_start_unix INTEGER PRIMARY KEY,
			interval_seconds INTEGER NOT NULL CHECK (interval_seconds > 0),
			requests INTEGER NOT NULL CHECK (requests >= 0),
			matched_requests INTEGER NOT NULL CHECK (matched_requests >= 0 AND matched_requests <= requests),
			response_bytes INTEGER NOT NULL CHECK (response_bytes >= 0),
			known_response_byte_rows INTEGER NOT NULL CHECK (known_response_byte_rows >= 0 AND known_response_byte_rows <= requests)
		)`,
		`CREATE TABLE IF NOT EXISTS sample_traffic_by_source (
			source_id TEXT NOT NULL,
			bucket_start_unix INTEGER NOT NULL,
			interval_seconds INTEGER NOT NULL CHECK (interval_seconds > 0),
			requests INTEGER NOT NULL CHECK (requests >= 0),
			matched_requests INTEGER NOT NULL CHECK (matched_requests >= 0 AND matched_requests <= requests),
			response_bytes INTEGER NOT NULL CHECK (response_bytes >= 0),
			known_response_byte_rows INTEGER NOT NULL CHECK (known_response_byte_rows >= 0 AND known_response_byte_rows <= requests),
			PRIMARY KEY (source_id, bucket_start_unix)
		)`,
		`CREATE TABLE IF NOT EXISTS response_time_samples (source_id TEXT NOT NULL, bucket_start_unix INTEGER NOT NULL, min_ms INTEGER NOT NULL, max_ms INTEGER NOT NULL, total_ms INTEGER NOT NULL, rows INTEGER NOT NULL, PRIMARY KEY(source_id,bucket_start_unix))`,
		`CREATE TABLE IF NOT EXISTS sample_response_time (source_id TEXT NOT NULL, bucket_start_unix INTEGER NOT NULL, min_ms INTEGER NOT NULL, max_ms INTEGER NOT NULL, total_ms INTEGER NOT NULL, rows INTEGER NOT NULL, PRIMARY KEY(source_id,bucket_start_unix))`,
		`CREATE TABLE IF NOT EXISTS history_response_time_samples (import_id TEXT NOT NULL, source_id TEXT NOT NULL, bucket_start_unix INTEGER NOT NULL, min_ms INTEGER NOT NULL, max_ms INTEGER NOT NULL, total_ms INTEGER NOT NULL, rows INTEGER NOT NULL, PRIMARY KEY(import_id,source_id,bucket_start_unix))`,
		`CREATE TABLE IF NOT EXISTS sample_history_response_time (import_id TEXT NOT NULL, source_id TEXT NOT NULL, bucket_start_unix INTEGER NOT NULL, min_ms INTEGER NOT NULL, max_ms INTEGER NOT NULL, total_ms INTEGER NOT NULL, rows INTEGER NOT NULL, PRIMARY KEY(import_id,source_id,bucket_start_unix))`,
		`CREATE TABLE IF NOT EXISTS detections (
			id INTEGER PRIMARY KEY,
			log_source TEXT NOT NULL DEFAULT '',
			source_id TEXT NOT NULL DEFAULT '',
			event_id TEXT NOT NULL DEFAULT '',
			fields_json TEXT NOT NULL DEFAULT '{}',
			is_void INTEGER CHECK (is_void IN (0, 1)),
			event_time_unix_ns INTEGER NOT NULL,
			event_time_text TEXT NOT NULL,
		recorded_at_unix_ms INTEGER NOT NULL,
		rule_id TEXT NOT NULL,
		grouping_id TEXT NOT NULL,
		group_values_json TEXT NOT NULL,
		trigger_ip TEXT NOT NULL,
		trigger_user_agent TEXT NOT NULL,
		method TEXT NOT NULL DEFAULT '',
		path TEXT NOT NULL DEFAULT '',
		raw_query TEXT NOT NULL DEFAULT '',
		protocol TEXT NOT NULL DEFAULT '',
		raw_event TEXT NOT NULL DEFAULT '',
		reason TEXT NOT NULL DEFAULT '',
		status INTEGER NOT NULL DEFAULT 0,
		request_count INTEGER NOT NULL CHECK (request_count > 0),
			window_millis INTEGER NOT NULL CHECK (window_millis > 0),
			threshold INTEGER NOT NULL CHECK (threshold > 0),
			dry_run INTEGER NOT NULL CHECK (dry_run IN (0, 1))
		)`,
		`CREATE TABLE IF NOT EXISTS active_blocks (
			ip TEXT PRIMARY KEY,
			rule_id TEXT NOT NULL,
			started_at_unix_ms INTEGER NOT NULL,
			expires_at_unix_ms INTEGER NOT NULL CHECK (expires_at_unix_ms > started_at_unix_ms),
			origin TEXT NOT NULL DEFAULT 'detected' CHECK (origin IN ('detected','external'))
		)`,
		// block_history is an append-only audit of threshold outcomes.  Unlike
		// active_blocks it is never pruned when a lease expires.
		`CREATE TABLE IF NOT EXISTS block_history (
			id INTEGER PRIMARY KEY,
			ip TEXT NOT NULL,
			rule_id TEXT NOT NULL,
			action TEXT NOT NULL,
			started_at_unix_ms INTEGER NOT NULL,
			expires_at_unix_ms INTEGER NOT NULL CHECK (expires_at_unix_ms > started_at_unix_ms),
			history_import_id TEXT,
			history_detection_id INTEGER
		)`,
		`CREATE TABLE IF NOT EXISTS block_escalations (
			rule_id TEXT NOT NULL,
			ip TEXT NOT NULL,
			strikes INTEGER NOT NULL CHECK (strikes > 0),
			last_blocked_at_unix_ms INTEGER NOT NULL,
			PRIMARY KEY (rule_id, ip)
		)`,
		`CREATE INDEX IF NOT EXISTS block_escalations_last_blocked ON block_escalations(last_blocked_at_unix_ms)`,
		`CREATE TABLE IF NOT EXISTS soft_block_decisions (
			site_id TEXT NOT NULL,
			rule_id TEXT NOT NULL,
			source_id TEXT NOT NULL,
			ip TEXT NOT NULL,
			created_at_unix_ms INTEGER NOT NULL,
			expires_at_unix_ms INTEGER NOT NULL,
			PRIMARY KEY (site_id, rule_id, ip),
			CHECK (expires_at_unix_ms > created_at_unix_ms)
		)`,
		`CREATE INDEX IF NOT EXISTS soft_block_decisions_expiry ON soft_block_decisions(expires_at_unix_ms)`,
		`CREATE TABLE IF NOT EXISTS soft_block_events (
			id INTEGER PRIMARY KEY,
			event_type TEXT NOT NULL,
			reason TEXT NOT NULL DEFAULT '',
			site_id TEXT NOT NULL,
			rule_id TEXT NOT NULL,
			source_id TEXT NOT NULL,
			ip TEXT NOT NULL,
			at_unix_ms INTEGER NOT NULL,
			expires_at_unix_ms INTEGER NOT NULL
		)`,
		`CREATE TABLE IF NOT EXISTS maintenance_state (
			key TEXT PRIMARY KEY,
			value TEXT NOT NULL
		)`,
		`CREATE TABLE IF NOT EXISTS history_imports (
			id TEXT PRIMARY KEY,
			source_id TEXT NOT NULL,
			created_at_unix_ms INTEGER NOT NULL,
			first_event_unix_ns INTEGER NOT NULL,
			last_event_unix_ns INTEGER NOT NULL,
			files INTEGER NOT NULL,
			lines INTEGER NOT NULL,
			parsed INTEGER NOT NULL,
			ignored INTEGER NOT NULL,
			malformed INTEGER NOT NULL,
			manifest_json TEXT NOT NULL
		)`,
		`CREATE TABLE IF NOT EXISTS history_detection_provenance (
			import_id TEXT NOT NULL,
			detection_id INTEGER NOT NULL,
			PRIMARY KEY (import_id, detection_id),
			UNIQUE (detection_id),
			FOREIGN KEY (import_id) REFERENCES history_imports(id) ON DELETE RESTRICT DEFERRABLE INITIALLY DEFERRED,
			FOREIGN KEY (detection_id) REFERENCES detections(id) ON DELETE RESTRICT
		)`,
		`CREATE TABLE IF NOT EXISTS history_traffic_samples (
			import_id TEXT NOT NULL,
			source_id TEXT NOT NULL,
			bucket_start_unix INTEGER NOT NULL,
			interval_seconds INTEGER NOT NULL CHECK (interval_seconds > 0),
			requests INTEGER NOT NULL CHECK (requests >= 0),
			matched_requests INTEGER NOT NULL CHECK (matched_requests >= 0 AND matched_requests <= requests),
			response_bytes INTEGER NOT NULL CHECK (response_bytes >= 0),
			known_response_byte_rows INTEGER NOT NULL CHECK (known_response_byte_rows >= 0 AND known_response_byte_rows <= requests),
			PRIMARY KEY (import_id, source_id, bucket_start_unix),
			FOREIGN KEY (import_id) REFERENCES history_imports(id) ON DELETE RESTRICT DEFERRABLE INITIALLY DEFERRED
		)`,
		`CREATE TABLE IF NOT EXISTS sample_history_traffic (
			import_id TEXT NOT NULL,
			source_id TEXT NOT NULL,
			bucket_start_unix INTEGER NOT NULL,
			interval_seconds INTEGER NOT NULL CHECK (interval_seconds > 0),
			requests INTEGER NOT NULL CHECK (requests >= 0),
			matched_requests INTEGER NOT NULL CHECK (matched_requests >= 0 AND matched_requests <= requests),
			response_bytes INTEGER NOT NULL CHECK (response_bytes >= 0),
			known_response_byte_rows INTEGER NOT NULL CHECK (known_response_byte_rows >= 0 AND known_response_byte_rows <= requests),
			PRIMARY KEY (import_id, source_id, bucket_start_unix),
			FOREIGN KEY (import_id) REFERENCES history_imports(id) ON DELETE RESTRICT DEFERRABLE INITIALLY DEFERRED
		)`,
		// A historical result records facts about its input separately from any
		// future claim over a shared-history period. This table is deliberately
		// metadata only: no live traffic or detections are changed by it.
		`CREATE TABLE IF NOT EXISTS history_coverage (
			import_id TEXT PRIMARY KEY,
			source_id TEXT NOT NULL,
			observed_from_unix_ns INTEGER NOT NULL,
			observed_to_unix_ns INTEGER NOT NULL,
			has_requested_period INTEGER NOT NULL CHECK (has_requested_period IN (0,1)),
			requested_from_unix_ns INTEGER,
			requested_to_unix_ns INTEGER,
			warmup_from_unix_ns INTEGER,
			warmup_complete INTEGER NOT NULL CHECK (warmup_complete IN (0,1)),
			analysis_config_id TEXT NOT NULL,
			CHECK (observed_to_unix_ns >= observed_from_unix_ns),
			CHECK ((has_requested_period=0 AND requested_from_unix_ns IS NULL AND requested_to_unix_ns IS NULL) OR
			       (has_requested_period=1 AND requested_from_unix_ns IS NOT NULL AND requested_to_unix_ns IS NOT NULL AND requested_to_unix_ns > requested_from_unix_ns)),
			FOREIGN KEY (import_id) REFERENCES history_imports(id) ON DELETE RESTRICT DEFERRABLE INITIALLY DEFERRED
		)`,
	}
	for _, statement := range statements {
		if _, err := store.db.ExecContext(ctx, statement); err != nil {
			return fmt.Errorf("create SQLite schema: %w", err)
		}
	}
	if err := store.addColumnIfMissing(ctx, "detections", "log_source", `TEXT NOT NULL DEFAULT ''`); err != nil {
		return err
	}
	if err := store.addColumnIfMissing(ctx, "active_blocks", "origin", `TEXT NOT NULL DEFAULT 'detected'`); err != nil {
		return err
	}
	for _, column := range []struct{ name, definition string }{
		{"detection_id", `INTEGER`},
		{"history_import_id", `TEXT`},
		{"history_detection_id", `INTEGER`},
	} {
		if err := store.addColumnIfMissing(ctx, "block_history", column.name, column.definition); err != nil {
			return err
		}
	}
	if err := store.migrateBlockHistory(ctx); err != nil {
		return err
	}
	for _, column := range []struct{ name, definition string }{
		{"source_id", `TEXT NOT NULL DEFAULT ''`},
		{"event_id", `TEXT NOT NULL DEFAULT ''`},
		{"fields_json", `TEXT NOT NULL DEFAULT '{}'`},
		{"is_void", `INTEGER CHECK (is_void IN (0, 1))`},
		{"method", `TEXT NOT NULL DEFAULT ''`},
		{"path", `TEXT NOT NULL DEFAULT ''`},
		{"raw_query", `TEXT NOT NULL DEFAULT ''`},
		{"protocol", `TEXT NOT NULL DEFAULT ''`},
		{"raw_event", `TEXT NOT NULL DEFAULT ''`},
		{"reason", `TEXT NOT NULL DEFAULT ''`},
		{"status", `INTEGER NOT NULL DEFAULT 0`},
	} {
		if err := store.addColumnIfMissing(ctx, "detections", column.name, column.definition); err != nil {
			return err
		}
	}
	if _, err := store.db.ExecContext(ctx, `UPDATE detections SET source_id=log_source WHERE source_id=''`); err != nil {
		return fmt.Errorf("backfill detection source IDs: %w", err)
	}
	if err := store.removeObsoleteColumns(ctx, "traffic_samples", "updated_at_unix_ms"); err != nil {
		return err
	}
	if err := store.renameColumnIfNeeded(ctx, "traffic_samples", "homepage_requests", "matched_requests"); err != nil {
		return err
	}
	if err := store.migrateDetections(ctx); err != nil {
		return err
	}
	for _, statement := range []string{
		`CREATE INDEX IF NOT EXISTS block_history_started_idx ON block_history(started_at_unix_ms DESC)`,
		`CREATE UNIQUE INDEX IF NOT EXISTS block_history_historical_detection_idx ON block_history(history_import_id,history_detection_id) WHERE history_import_id IS NOT NULL`,
		`CREATE INDEX IF NOT EXISTS block_history_live_void_dedupe_idx ON block_history(rule_id,ip,started_at_unix_ms DESC) WHERE action='void' AND history_import_id IS NULL`,
		`CREATE INDEX IF NOT EXISTS detections_event_time_idx ON detections(event_time_unix_ns)`,
		`CREATE INDEX IF NOT EXISTS detections_trigger_ip_time_idx ON detections(trigger_ip, event_time_unix_ns)`,
		`CREATE INDEX IF NOT EXISTS detections_grouping_time_idx ON detections(grouping_id, event_time_unix_ns)`,
		`CREATE INDEX IF NOT EXISTS history_detection_provenance_import_idx ON history_detection_provenance(import_id)`,
		`CREATE INDEX IF NOT EXISTS history_traffic_samples_period_idx ON history_traffic_samples(bucket_start_unix, import_id)`,
		`CREATE INDEX IF NOT EXISTS sample_history_traffic_period_idx ON sample_history_traffic(bucket_start_unix, import_id)`,
		`CREATE INDEX IF NOT EXISTS history_coverage_source_period_idx ON history_coverage(source_id, requested_from_unix_ns, requested_to_unix_ns)`,
	} {
		if _, err := store.db.ExecContext(ctx, statement); err != nil {
			return fmt.Errorf("create SQLite index: %w", err)
		}
	}
	// Preserve the useful part of the pre-journal state on upgrade.  This is
	// deliberately idempotent, so opening the database never duplicates it.
	if _, err := store.db.ExecContext(ctx, `INSERT INTO block_history(ip,rule_id,action,started_at_unix_ms,expires_at_unix_ms)
		SELECT ip,rule_id,CASE origin WHEN 'external' THEN 'external' ELSE 'block' END,started_at_unix_ms,expires_at_unix_ms
		FROM active_blocks a WHERE NOT EXISTS (
			SELECT 1 FROM block_history h WHERE h.ip=a.ip AND h.rule_id=a.rule_id AND h.started_at_unix_ms=a.started_at_unix_ms
		)`); err != nil {
		return fmt.Errorf("migrate active blocks into history: %w", err)
	}
	return nil
}

// migrateBlockHistory removes the early fixed action enum. Action IDs are
// configuration values (dry_run, nftables, iptables, soft_block, custom), so
// a fixed SQLite CHECK would make a new configured action unrecordable.
func (store *Store) migrateBlockHistory(ctx context.Context) error {
	var schema string
	if err := store.db.QueryRowContext(ctx, `SELECT sql FROM sqlite_master WHERE type='table' AND name='block_history'`).Scan(&schema); err != nil {
		return fmt.Errorf("inspect block history schema: %w", err)
	}
	if !strings.Contains(schema, "CHECK (action IN") {
		return nil
	}
	tx, err := store.db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("begin block history migration: %w", err)
	}
	defer tx.Rollback()
	if _, err := tx.ExecContext(ctx, `CREATE TABLE block_history_new (
		id INTEGER PRIMARY KEY,
		ip TEXT NOT NULL,
		rule_id TEXT NOT NULL,
		action TEXT NOT NULL,
		started_at_unix_ms INTEGER NOT NULL,
		expires_at_unix_ms INTEGER NOT NULL CHECK (expires_at_unix_ms > started_at_unix_ms),
		history_import_id TEXT,
		history_detection_id INTEGER,
		detection_id INTEGER
	)`); err != nil {
		return fmt.Errorf("create migrated block history: %w", err)
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO block_history_new(id,ip,rule_id,action,started_at_unix_ms,expires_at_unix_ms,history_import_id,history_detection_id,detection_id)
		SELECT id,ip,rule_id,action,started_at_unix_ms,expires_at_unix_ms,history_import_id,history_detection_id,detection_id FROM block_history`); err != nil {
		return fmt.Errorf("copy block history: %w", err)
	}
	if _, err := tx.ExecContext(ctx, `DROP TABLE block_history`); err != nil {
		return fmt.Errorf("drop old block history: %w", err)
	}
	if _, err := tx.ExecContext(ctx, `ALTER TABLE block_history_new RENAME TO block_history`); err != nil {
		return fmt.Errorf("rename migrated block history: %w", err)
	}
	return tx.Commit()
}

func (store *Store) addColumnIfMissing(ctx context.Context, table, column, declaration string) error {
	rows, err := store.db.QueryContext(ctx, `PRAGMA table_info(`+table+`)`)
	if err != nil {
		return fmt.Errorf("inspect %s schema: %w", table, err)
	}
	found := false
	for rows.Next() {
		var cid, notNull, primaryKey int
		var name, columnType string
		var defaultValue any
		if err := rows.Scan(&cid, &name, &columnType, &notNull, &defaultValue, &primaryKey); err != nil {
			rows.Close()
			return fmt.Errorf("read %s schema: %w", table, err)
		}
		found = found || name == column
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return fmt.Errorf("iterate %s schema: %w", table, err)
	}
	if err := rows.Close(); err != nil {
		return fmt.Errorf("close %s schema: %w", table, err)
	}
	if !found {
		if _, err := store.db.ExecContext(ctx, `ALTER TABLE `+table+` ADD COLUMN `+column+` `+declaration); err != nil {
			return fmt.Errorf("add %s.%s: %w", table, column, err)
		}
	}
	return nil
}

func (store *Store) renameColumnIfNeeded(ctx context.Context, table, oldName, newName string) error {
	rows, err := store.db.QueryContext(ctx, `PRAGMA table_info(`+table+`)`)
	if err != nil {
		return fmt.Errorf("inspect %s schema: %w", table, err)
	}
	var oldFound, newFound bool
	for rows.Next() {
		var cid, notNull, primaryKey int
		var name, columnType string
		var defaultValue any
		if err := rows.Scan(&cid, &name, &columnType, &notNull, &defaultValue, &primaryKey); err != nil {
			rows.Close()
			return fmt.Errorf("read %s schema: %w", table, err)
		}
		oldFound = oldFound || name == oldName
		newFound = newFound || name == newName
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return fmt.Errorf("iterate %s schema: %w", table, err)
	}
	if err := rows.Close(); err != nil {
		return fmt.Errorf("close %s schema: %w", table, err)
	}
	if oldFound && !newFound {
		if _, err := store.db.ExecContext(ctx, `ALTER TABLE `+table+` RENAME COLUMN `+oldName+` TO `+newName); err != nil {
			return fmt.Errorf("rename %s.%s: %w", table, oldName, err)
		}
	}
	return nil
}

// removeObsoleteColumns migrates older databases while preserving all rows.
func (store *Store) removeObsoleteColumns(ctx context.Context, table, obsolete string) error {
	rows, err := store.db.QueryContext(ctx, `PRAGMA table_info(`+table+`)`)
	if err != nil {
		return fmt.Errorf("inspect %s schema: %w", table, err)
	}
	found := false
	for rows.Next() {
		var cid, notNull, primaryKey int
		var name, columnType string
		var defaultValue any
		if err := rows.Scan(&cid, &name, &columnType, &notNull, &defaultValue, &primaryKey); err != nil {
			rows.Close()
			return fmt.Errorf("read %s schema: %w", table, err)
		}
		found = found || name == obsolete
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return fmt.Errorf("iterate %s schema: %w", table, err)
	}
	if err := rows.Close(); err != nil {
		return fmt.Errorf("close %s schema: %w", table, err)
	}
	if found {
		if _, err := store.db.ExecContext(ctx, `ALTER TABLE `+table+` DROP COLUMN `+obsolete); err != nil {
			return fmt.Errorf("remove obsolete column %s.%s: %w", table, obsolete, err)
		}
	}
	return nil
}

func (store *Store) migrateDetections(ctx context.Context) error {
	rows, err := store.db.QueryContext(ctx, `PRAGMA table_info(detections)`)
	if err != nil {
		return fmt.Errorf("inspect detections schema: %w", err)
	}
	obsolete := map[string]bool{
		"pattern_method": false, "pattern_path": false, "group_fields_json": false,
		"group_key_json": false, "suspicious_threshold": false, "severity": false,
		"outcome": false,
	}
	for rows.Next() {
		var cid, notNull, primaryKey int
		var name, columnType string
		var defaultValue any
		if err := rows.Scan(&cid, &name, &columnType, &notNull, &defaultValue, &primaryKey); err != nil {
			rows.Close()
			return fmt.Errorf("read detections schema: %w", err)
		}
		if _, exists := obsolete[name]; exists {
			obsolete[name] = true
		}
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return fmt.Errorf("iterate detections schema: %w", err)
	}
	if err := rows.Close(); err != nil {
		return fmt.Errorf("close detections schema: %w", err)
	}
	needsMigration := false
	for _, present := range obsolete {
		needsMigration = needsMigration || present
	}
	if !needsMigration {
		return nil
	}
	tx, err := store.db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("begin detections schema migration: %w", err)
	}
	defer tx.Rollback()
	if _, err := tx.ExecContext(ctx, `CREATE TABLE detections_new (
		id INTEGER PRIMARY KEY,
		log_source TEXT NOT NULL DEFAULT '',
		source_id TEXT NOT NULL DEFAULT '',
		event_id TEXT NOT NULL DEFAULT '',
		fields_json TEXT NOT NULL DEFAULT '{}',
		is_void INTEGER CHECK (is_void IN (0, 1)),
		event_time_unix_ns INTEGER NOT NULL,
		event_time_text TEXT NOT NULL,
		recorded_at_unix_ms INTEGER NOT NULL,
		rule_id TEXT NOT NULL,
		grouping_id TEXT NOT NULL,
		group_values_json TEXT NOT NULL,
		trigger_ip TEXT NOT NULL,
		trigger_user_agent TEXT NOT NULL,
		method TEXT NOT NULL DEFAULT '',
		path TEXT NOT NULL DEFAULT '',
		raw_query TEXT NOT NULL DEFAULT '',
		protocol TEXT NOT NULL DEFAULT '',
		raw_event TEXT NOT NULL DEFAULT '',
		reason TEXT NOT NULL DEFAULT '',
		status INTEGER NOT NULL DEFAULT 0,
		request_count INTEGER NOT NULL CHECK (request_count > 0),
			window_millis INTEGER NOT NULL CHECK (window_millis > 0),
			threshold INTEGER NOT NULL CHECK (threshold > 0),
			dry_run INTEGER NOT NULL CHECK (dry_run IN (0, 1))
	)`); err != nil {
		return fmt.Errorf("create migrated detections table: %w", err)
	}
	const persistedColumns = `id, log_source, source_id, event_id, fields_json, is_void, event_time_unix_ns, event_time_text, recorded_at_unix_ms,
		rule_id, grouping_id, group_values_json, trigger_ip, trigger_user_agent,
		method, path, raw_query, protocol, raw_event, reason, status,
		request_count, window_millis, threshold, dry_run`
	if _, err := tx.ExecContext(ctx, `INSERT INTO detections_new (`+persistedColumns+`) SELECT `+persistedColumns+` FROM detections`); err != nil {
		return fmt.Errorf("copy detections into migrated table: %w", err)
	}
	if _, err := tx.ExecContext(ctx, `DROP TABLE detections`); err != nil {
		return fmt.Errorf("drop old detections table: %w", err)
	}
	if _, err := tx.ExecContext(ctx, `ALTER TABLE detections_new RENAME TO detections`); err != nil {
		return fmt.Errorf("rename migrated detections table: %w", err)
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("commit detections schema migration: %w", err)
	}
	return nil
}

func (store *Store) WriteTrafficSamples(ctx context.Context, samples []metrics.Sample) error {
	if len(samples) == 0 {
		return nil
	}
	tx, err := store.db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("begin traffic sample transaction: %w", err)
	}
	defer tx.Rollback()

	statement, err := tx.PrepareContext(ctx, `INSERT INTO traffic_samples (
		bucket_start_unix, interval_seconds, requests, matched_requests,
		response_bytes, known_response_byte_rows
	) VALUES (?, ?, ?, ?, ?, ?)
	ON CONFLICT(bucket_start_unix) DO UPDATE SET
		requests = traffic_samples.requests + excluded.requests,
		matched_requests = traffic_samples.matched_requests + excluded.matched_requests,
		response_bytes = traffic_samples.response_bytes + excluded.response_bytes,
		known_response_byte_rows = traffic_samples.known_response_byte_rows + excluded.known_response_byte_rows`)
	if err != nil {
		return fmt.Errorf("prepare traffic sample write: %w", err)
	}
	defer statement.Close()
	sourceStatement, err := tx.PrepareContext(ctx, `INSERT INTO traffic_samples_by_source (
		source_id,bucket_start_unix,interval_seconds,requests,matched_requests,response_bytes,known_response_byte_rows
	) VALUES (?,?,?,?,?,?,?)
	ON CONFLICT(source_id,bucket_start_unix) DO UPDATE SET
		requests = traffic_samples_by_source.requests + excluded.requests,
		matched_requests = traffic_samples_by_source.matched_requests + excluded.matched_requests,
		response_bytes = traffic_samples_by_source.response_bytes + excluded.response_bytes,
		known_response_byte_rows = traffic_samples_by_source.known_response_byte_rows + excluded.known_response_byte_rows`)
	if err != nil {
		return fmt.Errorf("prepare per-source traffic sample write: %w", err)
	}
	defer sourceStatement.Close()
	newAggregateStatement, err := tx.PrepareContext(ctx, `INSERT INTO sample_traffic (
		bucket_start_unix, interval_seconds, requests, matched_requests,
		response_bytes, known_response_byte_rows
	) VALUES (?, ?, ?, ?, ?, ?)
	ON CONFLICT(bucket_start_unix) DO UPDATE SET
		requests = sample_traffic.requests + excluded.requests,
		matched_requests = sample_traffic.matched_requests + excluded.matched_requests,
		response_bytes = sample_traffic.response_bytes + excluded.response_bytes,
		known_response_byte_rows = sample_traffic.known_response_byte_rows + excluded.known_response_byte_rows`)
	if err != nil {
		return fmt.Errorf("prepare new traffic sample write: %w", err)
	}
	defer newAggregateStatement.Close()
	newSourceStatement, err := tx.PrepareContext(ctx, `INSERT INTO sample_traffic_by_source (
		source_id,bucket_start_unix,interval_seconds,requests,matched_requests,response_bytes,known_response_byte_rows
	) VALUES (?,?,?,?,?,?,?)
	ON CONFLICT(source_id,bucket_start_unix) DO UPDATE SET
		requests = sample_traffic_by_source.requests + excluded.requests,
		matched_requests = sample_traffic_by_source.matched_requests + excluded.matched_requests,
		response_bytes = sample_traffic_by_source.response_bytes + excluded.response_bytes,
		known_response_byte_rows = sample_traffic_by_source.known_response_byte_rows + excluded.known_response_byte_rows`)
	if err != nil {
		return fmt.Errorf("prepare new per-source traffic sample write: %w", err)
	}
	defer newSourceStatement.Close()

	for _, sample := range samples {
		if _, err := statement.ExecContext(ctx,
			sample.BucketStartUnix,
			sample.IntervalSeconds,
			sample.Requests,
			sample.MatchedRequests,
			sample.ResponseBytes,
			sample.KnownResponseByteRows,
		); err != nil {
			return fmt.Errorf("write traffic sample at %d: %w", sample.BucketStartUnix, err)
		}
		if _, err := sourceStatement.ExecContext(ctx, sample.SourceID, sample.BucketStartUnix, sample.IntervalSeconds, sample.Requests, sample.MatchedRequests, sample.ResponseBytes, sample.KnownResponseByteRows); err != nil {
			return fmt.Errorf("write traffic sample for source %q at %d: %w", sample.SourceID, sample.BucketStartUnix, err)
		}
		if _, err := newAggregateStatement.ExecContext(ctx, sample.BucketStartUnix, sample.IntervalSeconds, sample.Requests, sample.MatchedRequests, sample.ResponseBytes, sample.KnownResponseByteRows); err != nil {
			return fmt.Errorf("write new traffic sample at %d: %w", sample.BucketStartUnix, err)
		}
		if _, err := newSourceStatement.ExecContext(ctx, sample.SourceID, sample.BucketStartUnix, sample.IntervalSeconds, sample.Requests, sample.MatchedRequests, sample.ResponseBytes, sample.KnownResponseByteRows); err != nil {
			return fmt.Errorf("write new traffic sample for source %q at %d: %w", sample.SourceID, sample.BucketStartUnix, err)
		}
		if sample.ResponseTimeRows > 0 {
			_, err := tx.ExecContext(ctx, `INSERT INTO response_time_samples(source_id,bucket_start_unix,min_ms,max_ms,total_ms,rows) VALUES(?,?,?,?,?,?) ON CONFLICT(source_id,bucket_start_unix) DO UPDATE SET min_ms=MIN(response_time_samples.min_ms,excluded.min_ms),max_ms=MAX(response_time_samples.max_ms,excluded.max_ms),total_ms=response_time_samples.total_ms+excluded.total_ms,rows=response_time_samples.rows+excluded.rows`, sample.SourceID, sample.BucketStartUnix, sample.ResponseTimeMinMillis, sample.ResponseTimeMaxMillis, sample.ResponseTimeTotalMillis, sample.ResponseTimeRows)
			if err != nil {
				return err
			}
			_, err = tx.ExecContext(ctx, `INSERT INTO sample_response_time(source_id,bucket_start_unix,min_ms,max_ms,total_ms,rows) VALUES(?,?,?,?,?,?) ON CONFLICT(source_id,bucket_start_unix) DO UPDATE SET min_ms=MIN(sample_response_time.min_ms,excluded.min_ms),max_ms=MAX(sample_response_time.max_ms,excluded.max_ms),total_ms=sample_response_time.total_ms+excluded.total_ms,rows=sample_response_time.rows+excluded.rows`, sample.SourceID, sample.BucketStartUnix, sample.ResponseTimeMinMillis, sample.ResponseTimeMaxMillis, sample.ResponseTimeTotalMillis, sample.ResponseTimeRows)
			if err != nil {
				return err
			}
			_, err = tx.ExecContext(ctx, `INSERT INTO response_time_samples(source_id,bucket_start_unix,min_ms,max_ms,total_ms,rows) VALUES('',?,?,?,?,?) ON CONFLICT(source_id,bucket_start_unix) DO UPDATE SET min_ms=MIN(response_time_samples.min_ms,excluded.min_ms),max_ms=MAX(response_time_samples.max_ms,excluded.max_ms),total_ms=response_time_samples.total_ms+excluded.total_ms,rows=response_time_samples.rows+excluded.rows`, sample.BucketStartUnix, sample.ResponseTimeMinMillis, sample.ResponseTimeMaxMillis, sample.ResponseTimeTotalMillis, sample.ResponseTimeRows)
			if err != nil {
				return err
			}
			_, err = tx.ExecContext(ctx, `INSERT INTO sample_response_time(source_id,bucket_start_unix,min_ms,max_ms,total_ms,rows) VALUES('',?,?,?,?,?) ON CONFLICT(source_id,bucket_start_unix) DO UPDATE SET min_ms=MIN(sample_response_time.min_ms,excluded.min_ms),max_ms=MAX(sample_response_time.max_ms,excluded.max_ms),total_ms=sample_response_time.total_ms+excluded.total_ms,rows=sample_response_time.rows+excluded.rows`, sample.BucketStartUnix, sample.ResponseTimeMinMillis, sample.ResponseTimeMaxMillis, sample.ResponseTimeTotalMillis, sample.ResponseTimeRows)
			if err != nil {
				return err
			}
		}
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("commit traffic sample transaction: %w", err)
	}
	return nil
}

func (store *Store) RecordDetection(ctx context.Context, detection engine.Detection, event request.LegacyEvent) error {
	_, err := store.RecordDetectionID(ctx, detection, event)
	return err
}

// RecordDetectionID persists a live detection and returns its immutable ID.
func (store *Store) RecordDetectionID(ctx context.Context, detection engine.Detection, event request.LegacyEvent) (int64, error) {
	groupValues, err := json.Marshal([]string{detection.GroupValue})
	if err != nil {
		return 0, fmt.Errorf("encode detection group values: %w", err)
	}
	result, err := store.db.ExecContext(ctx, `INSERT INTO detections (
		log_source, source_id, event_time_unix_ns, event_time_text, recorded_at_unix_ms,
		rule_id, grouping_id, group_values_json,
		trigger_ip, trigger_user_agent, method, path, raw_query, protocol, raw_event, reason, status, request_count, window_millis,
		threshold, dry_run
	) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		detection.LogSource,
		detection.LogSource,
		event.Timestamp.UnixNano(),
		event.Timestamp.Format(time.RFC3339Nano),
		time.Now().UnixMilli(),
		detection.RuleID,
		string(detection.GroupField),
		string(groupValues),
		event.IP.Unmap().String(),
		event.UserAgent,
		event.Method,
		event.Path,
		event.RawQuery,
		event.Protocol,
		event.RawLine,
		detection.Reason,
		event.Status,
		detection.Count,
		detection.Window.Milliseconds(),
		detection.Threshold,
		detection.DryRun,
	)
	if err != nil {
		return 0, fmt.Errorf("record detection: %w", err)
	}
	id, err := result.LastInsertId()
	if err != nil {
		return 0, fmt.Errorf("read detection id: %w", err)
	}
	return id, nil
}

// RecordUniversalDetectionID persists a source-independent detection. Legacy
// HTTP columns stay empty; typed parsed fields are stored in fields_json.
func (store *Store) RecordUniversalDetectionID(ctx context.Context, detection engine.UniversalDetection, event request.UniversalEvent) (int64, error) {
	if err := event.Validate(); err != nil {
		return 0, fmt.Errorf("validate universal detection event: %w", err)
	}
	if event.IP == nil {
		return 0, fmt.Errorf("universal detection requires an IP group")
	}
	if !detection.GroupIP.IsValid() || event.IP.Unmap() != detection.GroupIP.Unmap() {
		return 0, fmt.Errorf("universal detection group IP does not match event IP")
	}
	if detection.SourceID != event.SourceID || detection.ParserID != event.ParserID {
		return 0, fmt.Errorf("universal detection source/parser identity does not match event")
	}
	groupValues, err := json.Marshal([]string{detection.GroupIP.Unmap().String()})
	if err != nil {
		return 0, fmt.Errorf("encode universal detection group values: %w", err)
	}
	fields := event.Fields
	if fields == nil {
		fields = map[string]request.TypedField{}
	}
	fieldsJSON, err := json.Marshal(fields)
	if err != nil {
		return 0, fmt.Errorf("encode universal event fields: %w", err)
	}
	isVoid := 0
	switch detection.ActionType {
	case "void":
		isVoid = 1
	case "challenge", "firewall":
	default:
		return 0, fmt.Errorf("unsupported universal detection action type %q", detection.ActionType)
	}
	result, err := store.db.ExecContext(ctx, `INSERT INTO detections (
		log_source, source_id, event_id, fields_json, is_void,
		event_time_unix_ns, event_time_text, recorded_at_unix_ms,
		rule_id, grouping_id, group_values_json, trigger_ip, trigger_user_agent,
		raw_event, request_count, window_millis, threshold, dry_run
	) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		detection.SourceID, detection.SourceID, detection.ParserID, string(fieldsJSON), isVoid,
		event.Timestamp.UnixNano(), event.Timestamp.Format(time.RFC3339Nano), time.Now().UnixMilli(),
		detection.RuleID, "ip", string(groupValues), detection.GroupIP.Unmap().String(), "",
		event.Raw, detection.Count, detection.Window.Milliseconds(), detection.Threshold, true,
	)
	if err != nil {
		return 0, fmt.Errorf("record universal detection: %w", err)
	}
	id, err := result.LastInsertId()
	if err != nil {
		return 0, fmt.Errorf("read universal detection id: %w", err)
	}
	return id, nil
}

// RecordBlock persists an applied firewall block. Calls for a newly applied
// block replace an expired record for the same IP; duplicate actions must not
// call this method, so their original expiry is preserved.
func (store *Store) RecordBlock(ctx context.Context, ip netip.Addr, ruleID string, startedAt, expiresAt time.Time) error {
	return store.RecordBlockWithAction(ctx, ip, ruleID, "block", startedAt, expiresAt)
}

// RecordBlockWithAction persists an applied action and its active firewall
// lease. action is the effective configured rule action.
func (store *Store) RecordBlockWithAction(ctx context.Context, ip netip.Addr, ruleID, action string, startedAt, expiresAt time.Time) error {
	return store.RecordBlockWithActionForDetection(ctx, ip, ruleID, action, startedAt, expiresAt, 0)
}

// RecordBlockWithActionForDetection links an applied action to its live detection.
func (store *Store) RecordBlockWithActionForDetection(ctx context.Context, ip netip.Addr, ruleID, action string, startedAt, expiresAt time.Time, detectionID int64) error {
	if !ip.IsValid() || ruleID == "" || action == "" || !expiresAt.After(startedAt) {
		return fmt.Errorf("invalid block record")
	}
	tx, err := store.db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("begin block record: %w", err)
	}
	defer tx.Rollback()
	_, err = tx.ExecContext(ctx, `INSERT INTO active_blocks (
		ip, rule_id, started_at_unix_ms, expires_at_unix_ms, origin
	) VALUES (?, ?, ?, ?, 'detected')
	ON CONFLICT(ip) DO UPDATE SET
		rule_id = excluded.rule_id,
		started_at_unix_ms = excluded.started_at_unix_ms,
		expires_at_unix_ms = excluded.expires_at_unix_ms,
		origin = excluded.origin`,
		ip.Unmap().String(), ruleID, startedAt.UnixMilli(), expiresAt.UnixMilli())
	if err != nil {
		return fmt.Errorf("record active block for %s: %w", ip, err)
	}
	if err := insertBlockHistoryForDetection(ctx, tx, ip, ruleID, action, startedAt, expiresAt, detectionID); err != nil {
		return err
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("commit block record: %w", err)
	}
	return nil
}

// RecordObservedBlock records a threshold crossing in observation mode.  It
// intentionally does not create an active firewall lease.
func (store *Store) RecordObservedBlock(ctx context.Context, ip netip.Addr, ruleID string, startedAt, expiresAt time.Time) error {
	if !ip.IsValid() || ruleID == "" || !expiresAt.After(startedAt) {
		return fmt.Errorf("invalid observed block record")
	}
	if err := insertBlockHistory(ctx, store.db, ip, ruleID, "dry_run", startedAt, expiresAt); err != nil {
		return err
	}
	return nil
}

// RecordVoidDedupe atomically records one live void action unless the same
// rule/IP has a live void history row newer than now-ttl. Historical rows are
// excluded from the lease window. The return value is true when inserted and
// false when an existing live row suppressed this action.
func (store *Store) RecordVoidDedupe(ctx context.Context, ip netip.Addr, ruleID string, now time.Time, ttl time.Duration, detectionID int64) (bool, error) {
	if !ip.IsValid() || ruleID == "" || ttl <= 0 || detectionID < 0 {
		return false, fmt.Errorf("invalid void dedupe record")
	}
	expiresAt := now.Add(ttl)
	startedAtMS, expiresAtMS := now.UnixMilli(), expiresAt.UnixMilli()
	if expiresAtMS <= startedAtMS {
		return false, fmt.Errorf("void dedupe ttl is below SQLite millisecond precision")
	}
	address := ip.Unmap().String()
	result, err := store.db.ExecContext(ctx, `INSERT INTO block_history(
		ip,rule_id,action,started_at_unix_ms,expires_at_unix_ms,detection_id
	)
	SELECT ?,?,'void',?,?,NULLIF(?,0)
	WHERE NOT EXISTS (
		SELECT 1 FROM block_history
		WHERE action='void' AND history_import_id IS NULL AND rule_id=? AND ip=? AND started_at_unix_ms>?
	)`, address, ruleID, startedAtMS, expiresAtMS, detectionID, ruleID, address, now.Add(-ttl).UnixMilli())
	if err != nil {
		return false, fmt.Errorf("record void dedupe for %s: %w", address, err)
	}
	rows, err := result.RowsAffected()
	if err != nil {
		return false, fmt.Errorf("read void dedupe result: %w", err)
	}
	return rows > 0, nil
}

// RecordHistoricalObservation records what a provenance-scoped historical
// detection would have done.  It is explicitly an observation: it never
// creates an active lease or touches the firewall.  The import/detection key
// makes repeated publication of the same immutable result idempotent.
func (store *Store) RecordHistoricalObservation(ctx context.Context, importID string, detectionID int64, ip netip.Addr, ruleID string, startedAt, expiresAt time.Time) (bool, error) {
	if importID == "" || detectionID < 1 || !ip.IsValid() || ruleID == "" || !expiresAt.After(startedAt) {
		return false, fmt.Errorf("invalid historical observation record")
	}
	result, err := store.db.ExecContext(ctx, `INSERT INTO block_history(ip,rule_id,action,started_at_unix_ms,expires_at_unix_ms,history_import_id,history_detection_id)
		VALUES(?,?, 'dry_run', ?,?,?,?) ON CONFLICT(history_import_id,history_detection_id) WHERE history_import_id IS NOT NULL DO NOTHING`,
		ip.Unmap().String(), ruleID, startedAt.UnixMilli(), expiresAt.UnixMilli(), importID, detectionID)
	if err != nil {
		return false, fmt.Errorf("record historical observation for %s: %w", ip, err)
	}
	changed, err := result.RowsAffected()
	if err != nil {
		return false, err
	}
	return changed > 0, nil
}

// DeleteHistoricalObservations removes only projections for a rewritten
// historical rule interval.  Live observations and real blocks are untouched.
func (store *Store) DeleteHistoricalObservations(ctx context.Context, importID, ruleID string, from, to time.Time) error {
	if importID == "" || ruleID == "" || !from.Before(to) {
		return fmt.Errorf("invalid historical observation deletion")
	}
	if _, err := store.db.ExecContext(ctx, `DELETE FROM block_history WHERE history_import_id=? AND rule_id=? AND started_at_unix_ms>=? AND started_at_unix_ms<?`, importID, ruleID, from.UnixMilli(), to.UnixMilli()); err != nil {
		return fmt.Errorf("delete historical observations: %w", err)
	}
	return nil
}

// BackfillBlockHistoryActions upgrades early generic "block" audit rows once
// the daemon knows each rule's effective configured action.
func (store *Store) BackfillBlockHistoryActions(ctx context.Context, actions map[string]string) error {
	if len(actions) == 0 {
		return nil
	}
	tx, err := store.db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("begin block action backfill: %w", err)
	}
	defer tx.Rollback()
	for ruleID, action := range actions {
		if ruleID == "" || action == "" {
			continue
		}
		if _, err := tx.ExecContext(ctx, `UPDATE block_history SET action=? WHERE action='block' AND rule_id=?`, action, ruleID); err != nil {
			return fmt.Errorf("backfill action for rule %s: %w", ruleID, err)
		}
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("commit block action backfill: %w", err)
	}
	return nil
}

type blockHistoryWriter interface {
	ExecContext(context.Context, string, ...any) (sql.Result, error)
}

func insertBlockHistory(ctx context.Context, db blockHistoryWriter, ip netip.Addr, ruleID, action string, startedAt, expiresAt time.Time) error {
	return insertBlockHistoryForDetection(ctx, db, ip, ruleID, action, startedAt, expiresAt, 0)
}

func insertBlockHistoryForDetection(ctx context.Context, db blockHistoryWriter, ip netip.Addr, ruleID, action string, startedAt, expiresAt time.Time, detectionID int64) error {
	if _, err := db.ExecContext(ctx, `INSERT INTO block_history(ip,rule_id,action,started_at_unix_ms,expires_at_unix_ms,detection_id) VALUES(?,?,?,?,?,NULLIF(?,0))`, ip.Unmap().String(), ruleID, action, startedAt.UnixMilli(), expiresAt.UnixMilli(), detectionID); err != nil {
		return fmt.Errorf("record block history for %s: %w", ip, err)
	}
	return nil
}

// FirewallBlock is an unexpired lease observed in one of LogBan's managed
// firewall sets. It intentionally carries no rule ID because the firewall
// cannot reliably provide one.
type FirewallBlock struct {
	IP        netip.Addr
	ExpiresAt time.Time
}

// ReconcileFirewallBlocks makes the supplied managed-firewall snapshot match
// active_blocks in one transaction. Callers must finish reading the firewall
// before calling this method so a read error cannot change SQLite.
func (store *Store) ReconcileFirewallBlocks(ctx context.Context, now time.Time, firewall []FirewallBlock) (imported, removed int, err error) {
	tx, err := store.db.BeginTx(ctx, nil)
	if err != nil {
		return 0, 0, fmt.Errorf("begin firewall reconciliation: %w", err)
	}
	defer tx.Rollback()
	// Expiry is meaningful only after the firewall snapshot was read
	// successfully. This keeps the no-delete-on-read-error guarantee while
	// ensuring an explicit reconcile also removes stale SQLite leases.
	if _, err = tx.ExecContext(ctx, `DELETE FROM active_blocks WHERE expires_at_unix_ms <= ?`, now.UnixMilli()); err != nil {
		return 0, 0, fmt.Errorf("prune expired blocks for reconciliation: %w", err)
	}
	rows, err := tx.QueryContext(ctx, `SELECT ip, rule_id, started_at_unix_ms, expires_at_unix_ms, origin FROM active_blocks WHERE expires_at_unix_ms > ?`, now.UnixMilli())
	if err != nil {
		return 0, 0, fmt.Errorf("read active blocks for reconciliation: %w", err)
	}
	stored := map[netip.Addr]BlockRow{}
	for rows.Next() {
		var row BlockRow
		var value string
		var started, expires int64
		if err := rows.Scan(&value, &row.RuleID, &started, &expires, &row.Origin); err != nil {
			rows.Close()
			return 0, 0, err
		}
		ip, parseErr := netip.ParseAddr(value)
		if parseErr != nil {
			rows.Close()
			return 0, 0, fmt.Errorf("read invalid stored block IP %q: %w", value, parseErr)
		}
		row.IP = ip.Unmap()
		row.StartedAt = time.UnixMilli(started)
		row.ExpiresAt = time.UnixMilli(expires)
		stored[row.IP] = row
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return 0, 0, err
	}
	rows.Close()
	present := map[netip.Addr]FirewallBlock{}
	for _, block := range firewall {
		if block.IP.IsValid() && block.ExpiresAt.After(now) {
			present[block.IP.Unmap()] = block
		}
	}
	for ip, block := range present {
		_, exists := stored[ip]
		if !exists {
			if _, err = tx.ExecContext(ctx, `INSERT INTO active_blocks(ip,rule_id,started_at_unix_ms,expires_at_unix_ms,origin) VALUES(?, 'external-firewall', ?, ?, 'external')
				ON CONFLICT(ip) DO UPDATE SET rule_id=excluded.rule_id, started_at_unix_ms=excluded.started_at_unix_ms, expires_at_unix_ms=excluded.expires_at_unix_ms, origin=excluded.origin`, ip.String(), now.UnixMilli(), block.ExpiresAt.UnixMilli()); err != nil {
				return 0, 0, fmt.Errorf("import firewall block %s: %w", ip, err)
			}
			if err = insertBlockHistory(ctx, tx, ip, "external-firewall", "external", now, block.ExpiresAt); err != nil {
				return 0, 0, err
			}
			imported++
			continue
		}
		// Rule and origin remain the SQLite metadata for an existing lease.
		_, err = tx.ExecContext(ctx, `UPDATE active_blocks SET expires_at_unix_ms=? WHERE ip=?`, block.ExpiresAt.UnixMilli(), ip.String())
		if err != nil {
			return 0, 0, fmt.Errorf("update firewall block %s: %w", ip, err)
		}
	}
	for ip := range stored {
		if _, ok := present[ip]; !ok {
			if _, err = tx.ExecContext(ctx, `DELETE FROM active_blocks WHERE ip=?`, ip.String()); err != nil {
				return 0, 0, fmt.Errorf("remove absent firewall block %s: %w", ip, err)
			}
			removed++
		}
	}
	if err = tx.Commit(); err != nil {
		return 0, 0, fmt.Errorf("commit firewall reconciliation: %w", err)
	}
	return imported, removed, nil
}

func (store *Store) PruneExpiredBlocks(ctx context.Context, now time.Time) error {
	if _, err := store.db.ExecContext(ctx, `DELETE FROM active_blocks WHERE expires_at_unix_ms <= ?`, now.UnixMilli()); err != nil {
		return fmt.Errorf("prune expired block records: %w", err)
	}
	return nil
}

func (store *Store) UnexpiredBlocks(ctx context.Context, now time.Time) ([]BlockRow, error) {
	return queryActiveBlocks(ctx, store.db, now, 0)
}

func (store *Store) DeleteBlock(ctx context.Context, ip netip.Addr) error {
	if !ip.IsValid() {
		return fmt.Errorf("invalid block IP")
	}
	if _, err := store.db.ExecContext(ctx, `DELETE FROM active_blocks WHERE ip = ?`, ip.Unmap().String()); err != nil {
		return fmt.Errorf("delete active block record for %s: %w", ip, err)
	}
	return nil
}

const nftMigrationStateKey = "nftables_to_soft_block"

func (store *Store) NFTMigrationState(ctx context.Context) (string, error) {
	var value string
	err := store.db.QueryRowContext(ctx, `SELECT value FROM maintenance_state WHERE key = ?`, nftMigrationStateKey).Scan(&value)
	if err == sql.ErrNoRows {
		return "", nil
	}
	if err != nil {
		return "", fmt.Errorf("read nftables migration state: %w", err)
	}
	return value, nil
}

func (store *Store) MarkNFTMigrationPending(ctx context.Context) error {
	_, err := store.db.ExecContext(ctx, `INSERT INTO maintenance_state(key,value) VALUES(?, 'firewall_pending')
		ON CONFLICT(key) DO UPDATE SET value=excluded.value`, nftMigrationStateKey)
	if err != nil {
		return fmt.Errorf("record pending nftables migration: %w", err)
	}
	return nil
}

// CompleteNFTMigration cancels legacy firewall records only after the owned
// nftables table has been removed. The transaction makes retries idempotent.
func (store *Store) CompleteNFTMigration(ctx context.Context) (int64, error) {
	tx, err := store.db.BeginTx(ctx, nil)
	if err != nil {
		return 0, fmt.Errorf("begin nftables migration completion: %w", err)
	}
	defer tx.Rollback()
	result, err := tx.ExecContext(ctx, `DELETE FROM active_blocks`)
	if err != nil {
		return 0, fmt.Errorf("cancel legacy active block records: %w", err)
	}
	removed, err := result.RowsAffected()
	if err != nil {
		return 0, fmt.Errorf("count cancelled active block records: %w", err)
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO maintenance_state(key,value) VALUES(?, 'complete')
		ON CONFLICT(key) DO UPDATE SET value=excluded.value`, nftMigrationStateKey); err != nil {
		return 0, fmt.Errorf("record completed nftables migration: %w", err)
	}
	if err := tx.Commit(); err != nil {
		return 0, fmt.Errorf("commit nftables migration completion: %w", err)
	}
	return removed, nil
}

func (store *Store) Close() error {
	if err := store.db.Close(); err != nil {
		return fmt.Errorf("close SQLite database: %w", err)
	}
	return nil
}
