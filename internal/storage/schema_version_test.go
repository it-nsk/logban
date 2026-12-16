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
