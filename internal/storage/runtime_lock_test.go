package storage

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestDatabaseRuntimeLockExcludesConcurrentOwnerAndReleases(t *testing.T) {
	databasePath := filepath.Join(t.TempDir(), "state.sqlite")
	lockPath, err := DatabaseRuntimeLockPath(databasePath)
	if err != nil || lockPath != databasePath+".runtime.lock" {
		t.Fatalf("lock path=%q err=%v", lockPath, err)
	}
	first, err := AcquireDatabaseRuntimeLock(databasePath)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := AcquireDatabaseRuntimeLock(databasePath); err == nil || !strings.Contains(err.Error(), "already locked") {
		t.Fatalf("second lock acquisition error=%v", err)
	}
	if err := first.Close(); err != nil {
		t.Fatal(err)
	}
	second, err := AcquireDatabaseRuntimeLock(databasePath)
	if err != nil {
		t.Fatalf("acquire after release: %v", err)
	}
	if err := second.Close(); err != nil {
		t.Fatal(err)
	}
	alias := filepath.Join(filepath.Dir(databasePath), "db-alias.sqlite")
	if err := os.WriteFile(databasePath, nil, 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(databasePath, alias); err != nil {
		t.Skipf("symlink unavailable: %v", err)
	}
	canonical, err := AcquireDatabaseRuntimeLock(databasePath)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := AcquireDatabaseRuntimeLock(alias); err == nil {
		canonical.Close()
		t.Fatal("symlink alias bypassed the database runtime lock")
	}
	if err := canonical.Close(); err != nil {
		t.Fatal(err)
	}
}
