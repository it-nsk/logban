package storage

import (
	"database/sql"
	"path/filepath"
	"strings"
	"testing"

	_ "github.com/mattn/go-sqlite3"
)

func TestOpenSetsSchemaVersionOnFreshDatabase(t *testing.T) {
	path := filepath.Join(t.TempDir(), "fresh.sqlite")
	store, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	var version int
	if err := store.db.QueryRow("PRAGMA user_version").Scan(&version); err != nil {
		t.Fatal(err)
	}
	if version != currentSchemaVersion {
		t.Fatalf("user_version = %d, want %d", version, currentSchemaVersion)
	}
	if err := store.Close(); err != nil {
		t.Fatal(err)
	}
	reopened, err := Open(path)
	if err != nil {
		t.Fatalf("reopen schema v%d: %v", currentSchemaVersion, err)
	}
	defer reopened.Close()
	if err := reopened.db.QueryRow("PRAGMA user_version").Scan(&version); err != nil {
		t.Fatal(err)
	}
	if version != currentSchemaVersion {
		t.Fatalf("reopened user_version = %d, want %d", version, currentSchemaVersion)
	}
}

func TestOpenUpgradesLegacyZeroVersionDatabase(t *testing.T) {
	path := filepath.Join(t.TempDir(), "legacy-v0.sqlite")
	db, err := sql.Open("sqlite3", path)
	if err != nil {
		t.Fatal(err)
	}
	_, err = db.Exec(`CREATE TABLE detections (
		id INTEGER PRIMARY KEY, log_source TEXT NOT NULL DEFAULT '', event_time_unix_ns INTEGER NOT NULL,
		event_time_text TEXT NOT NULL, recorded_at_unix_ms INTEGER NOT NULL, rule_id TEXT NOT NULL,
		grouping_id TEXT NOT NULL, group_values_json TEXT NOT NULL, trigger_ip TEXT NOT NULL,
		trigger_user_agent TEXT NOT NULL, method TEXT NOT NULL DEFAULT '', path TEXT NOT NULL DEFAULT '',
		status INTEGER NOT NULL DEFAULT 0, request_count INTEGER NOT NULL, window_millis INTEGER NOT NULL,
		threshold INTEGER NOT NULL, dry_run INTEGER NOT NULL);
		INSERT INTO detections(id,log_source,event_time_unix_ns,event_time_text,recorded_at_unix_ms,rule_id,grouping_id,group_values_json,trigger_ip,trigger_user_agent,method,path,status,request_count,window_millis,threshold,dry_run)
		VALUES(9,'web',100,'legacy',200,'r','ip','["192.0.2.1"]','192.0.2.1','ua','GET','/login',200,2,1000,2,1)`)
	if err != nil {
		db.Close()
		t.Fatal(err)
	}
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}
	store, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	var version int
	if err := store.db.QueryRow("PRAGMA user_version").Scan(&version); err != nil {
		t.Fatal(err)
	}
	if version != currentSchemaVersion {
		t.Fatalf("user_version = %d, want %d", version, currentSchemaVersion)
	}
	var sourceID, fields string
	if err := store.db.QueryRow("SELECT source_id,fields_json FROM detections WHERE id=9").Scan(&sourceID, &fields); err != nil {
		t.Fatal(err)
	}
	if sourceID != "web" || fields != "{}" {
		t.Fatalf("legacy detection after migration source=%q fields=%q", sourceID, fields)
	}
}

func TestOpenUpgradesVersionOneWithoutCopyingExistingTrafficRows(t *testing.T) {
	path := filepath.Join(t.TempDir(), "legacy-v1.sqlite")
	store, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := store.Close(); err != nil {
		t.Fatal(err)
	}
	db, err := sql.Open("sqlite3", path)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`DROP TABLE sample_traffic;
		DROP TABLE sample_traffic_by_source;
		DROP TABLE sample_response_time;
		DROP TABLE sample_history_traffic;
		DROP TABLE sample_history_response_time;
		PRAGMA user_version=1;
		INSERT INTO traffic_samples(bucket_start_unix,interval_seconds,requests,matched_requests,response_bytes,known_response_byte_rows) VALUES(100,15,4,2,80,3);
		INSERT INTO traffic_samples_by_source(source_id,bucket_start_unix,interval_seconds,requests,matched_requests,response_bytes,known_response_byte_rows) VALUES('web',100,15,4,2,80,3)`); err != nil {
		db.Close()
		t.Fatal(err)
	}
	var newTables int
	if err := db.QueryRow("SELECT COUNT(*) FROM sqlite_master WHERE type='table' AND name IN ('sample_traffic','sample_traffic_by_source','sample_response_time','sample_history_traffic','sample_history_response_time')").Scan(&newTables); err != nil {
		db.Close()
		t.Fatal(err)
	}
	if newTables != 0 {
		db.Close()
		t.Fatalf("version-1 fixture contains %d new projection tables", newTables)
	}
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}
	upgraded, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer upgraded.Close()
	var version, oldRequests, newRequests int
	if err := upgraded.db.QueryRow("PRAGMA user_version").Scan(&version); err != nil {
		t.Fatal(err)
	}
	if err := upgraded.db.QueryRow("SELECT requests FROM traffic_samples WHERE bucket_start_unix=100").Scan(&oldRequests); err != nil {
		t.Fatal(err)
	}
	if err := upgraded.db.QueryRow("SELECT COUNT(*) FROM sample_traffic").Scan(&newRequests); err != nil {
		t.Fatal(err)
	}
	if version != currentSchemaVersion || oldRequests != 4 || newRequests != 0 {
		t.Fatalf("upgrade version=%d old requests=%d new rows=%d", version, oldRequests, newRequests)
	}
}

func TestOpenUpgradesVersionTwoWithoutCopyingExistingResponseTimeRows(t *testing.T) {
	path := filepath.Join(t.TempDir(), "legacy-v2.sqlite")
	store, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := store.Close(); err != nil {
		t.Fatal(err)
	}
	db, err := sql.Open("sqlite3", path)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`DROP TABLE sample_response_time;
		DROP TABLE sample_history_traffic;
		DROP TABLE sample_history_response_time;
		PRAGMA user_version=2;
		INSERT INTO response_time_samples(source_id,bucket_start_unix,min_ms,max_ms,total_ms,rows) VALUES('web',100,3,7,10,2);
		INSERT INTO response_time_samples(source_id,bucket_start_unix,min_ms,max_ms,total_ms,rows) VALUES('',100,3,7,10,2)`); err != nil {
		db.Close()
		t.Fatal(err)
	}
	var targetTables int
	if err := db.QueryRow("SELECT COUNT(*) FROM sqlite_master WHERE type='table' AND name='sample_response_time'").Scan(&targetTables); err != nil {
		db.Close()
		t.Fatal(err)
	}
	if targetTables != 0 {
		db.Close()
		t.Fatalf("version-2 fixture contains %d target tables", targetTables)
	}
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}
	upgraded, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer upgraded.Close()
	var version, minMS, maxMS, totalMS, rows, newRows int
	if err := upgraded.db.QueryRow("PRAGMA user_version").Scan(&version); err != nil {
		t.Fatal(err)
	}
	if err := upgraded.db.QueryRow("SELECT min_ms,max_ms,total_ms,rows FROM response_time_samples WHERE source_id='web' AND bucket_start_unix=100").Scan(&minMS, &maxMS, &totalMS, &rows); err != nil {
		t.Fatal(err)
	}
	if err := upgraded.db.QueryRow("SELECT COUNT(*) FROM sample_response_time").Scan(&newRows); err != nil {
		t.Fatal(err)
	}
	if version != currentSchemaVersion || minMS != 3 || maxMS != 7 || totalMS != 10 || rows != 2 || newRows != 0 {
		t.Fatalf("upgrade version=%d legacy=%d/%d/%d/%d new rows=%d", version, minMS, maxMS, totalMS, rows, newRows)
	}
}

func TestOpenUpgradesVersionThreeWithoutCopyingExistingHistoryRows(t *testing.T) {
	path := filepath.Join(t.TempDir(), "legacy-v3.sqlite")
	store, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := store.Close(); err != nil {
		t.Fatal(err)
	}
	db, err := sql.Open("sqlite3", path)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`DROP TABLE sample_history_traffic;
		DROP TABLE sample_history_response_time;
		PRAGMA user_version=3;
		INSERT INTO history_imports(id,source_id,created_at_unix_ms,first_event_unix_ns,last_event_unix_ns,files,lines,parsed,ignored,malformed,manifest_json)
		VALUES('legacy','web',1,10,20,1,1,1,0,0,'{}');
		INSERT INTO history_traffic_samples(import_id,source_id,bucket_start_unix,interval_seconds,requests,matched_requests,response_bytes,known_response_byte_rows)
		VALUES('legacy','web',100,15,4,2,80,3);
		INSERT INTO history_response_time_samples(import_id,source_id,bucket_start_unix,min_ms,max_ms,total_ms,rows)
		VALUES('legacy','web',100,3,7,10,2)`); err != nil {
		db.Close()
		t.Fatal(err)
	}
	var targetTables int
	if err := db.QueryRow("SELECT COUNT(*) FROM sqlite_master WHERE type='table' AND name IN ('sample_history_traffic','sample_history_response_time')").Scan(&targetTables); err != nil {
		db.Close()
		t.Fatal(err)
	}
	if targetTables != 0 {
		db.Close()
		t.Fatalf("version-3 fixture contains %d target history tables", targetTables)
	}
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}

	upgraded, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer upgraded.Close()
	var version, oldTraffic, newTraffic, oldResponse, newResponse int
	if err := upgraded.db.QueryRow("PRAGMA user_version").Scan(&version); err != nil {
		t.Fatal(err)
	}
	if err := upgraded.db.QueryRow("SELECT COUNT(*) FROM history_traffic_samples").Scan(&oldTraffic); err != nil {
		t.Fatal(err)
	}
	if err := upgraded.db.QueryRow("SELECT COUNT(*) FROM sample_history_traffic").Scan(&newTraffic); err != nil {
		t.Fatal(err)
	}
	if err := upgraded.db.QueryRow("SELECT COUNT(*) FROM history_response_time_samples").Scan(&oldResponse); err != nil {
		t.Fatal(err)
	}
	if err := upgraded.db.QueryRow("SELECT COUNT(*) FROM sample_history_response_time").Scan(&newResponse); err != nil {
		t.Fatal(err)
	}
	if version != currentSchemaVersion || oldTraffic != 1 || newTraffic != 0 || oldResponse != 1 || newResponse != 0 {
		t.Fatalf("upgrade version=%d traffic old/new=%d/%d response old/new=%d/%d", version, oldTraffic, newTraffic, oldResponse, newResponse)
	}
}

func TestOpenUpgradesVersionFourWithoutCopyingBlockHistoryRows(t *testing.T) {
	path := filepath.Join(t.TempDir(), "legacy-v4.sqlite")
	store, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.db.Exec(`INSERT INTO block_history(ip,rule_id,action,started_at_unix_ms,expires_at_unix_ms)
		VALUES('192.0.2.44','legacy','dry_run',100,200)`); err != nil {
		store.Close()
		t.Fatal(err)
	}
	if _, err := store.db.Exec(`DROP INDEX block_history_live_void_dedupe_idx; PRAGMA user_version=4`); err != nil {
		store.Close()
		t.Fatal(err)
	}
	if err := store.Close(); err != nil {
		t.Fatal(err)
	}

	upgraded, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer upgraded.Close()
	var version, rows int
	if err := upgraded.db.QueryRow("PRAGMA user_version").Scan(&version); err != nil {
		t.Fatal(err)
	}
	if err := upgraded.db.QueryRow("SELECT COUNT(*) FROM block_history").Scan(&rows); err != nil {
		t.Fatal(err)
	}
	var indexSQL string
	if err := upgraded.db.QueryRow(`SELECT sql FROM sqlite_master WHERE type='index' AND name='block_history_live_void_dedupe_idx'`).Scan(&indexSQL); err != nil {
		t.Fatal(err)
	}
	if version != currentSchemaVersion || rows != 1 || !strings.Contains(indexSQL, "action='void'") || !strings.Contains(indexSQL, "history_import_id IS NULL") {
		t.Fatalf("v4 upgrade version=%d rows=%d index=%q", version, rows, indexSQL)
	}
}

func TestOpenRejectsUnknownFutureSchemaVersionWithoutChangingIt(t *testing.T) {
	path := filepath.Join(t.TempDir(), "future.sqlite")
	db, err := sql.Open("sqlite3", path)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec("PRAGMA user_version = 99"); err != nil {
		db.Close()
		t.Fatal(err)
	}
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}
	store, err := Open(path)
	if err == nil {
		store.Close()
		t.Fatal("future schema version was accepted")
	}
	if !strings.Contains(err.Error(), "newer than supported") {
		t.Fatalf("future version error = %v", err)
	}
	check, err := sql.Open("sqlite3", path)
	if err != nil {
		t.Fatal(err)
	}
	defer check.Close()
	var version int
	if err := check.QueryRow("PRAGMA user_version").Scan(&version); err != nil {
		t.Fatal(err)
	}
	if version != 99 {
		t.Fatalf("future user_version changed to %d", version)
	}
	var tables int
	if err := check.QueryRow("SELECT COUNT(*) FROM sqlite_master WHERE type='table' AND name='traffic_samples'").Scan(&tables); err != nil {
		t.Fatal(err)
	}
	if tables != 0 {
		t.Fatal("schema changes were made before rejecting future version")
	}
}

func TestOpenDoesNotMarkVersionWhenSchemaSetupFails(t *testing.T) {
	path := filepath.Join(t.TempDir(), "broken-v0.sqlite")
	db, err := sql.Open("sqlite3", path)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec("CREATE TABLE block_history(id INTEGER PRIMARY KEY)"); err != nil {
		db.Close()
		t.Fatal(err)
	}
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}
	if store, err := Open(path); err == nil {
		store.Close()
		t.Fatal("incompatible legacy schema unexpectedly opened")
	}
	check, err := sql.Open("sqlite3", path)
	if err != nil {
		t.Fatal(err)
	}
	defer check.Close()
	var version int
	if err := check.QueryRow("PRAGMA user_version").Scan(&version); err != nil {
		t.Fatal(err)
	}
	if version != 0 {
		t.Fatalf("failed schema setup set user_version=%d, want 0", version)
	}
}
