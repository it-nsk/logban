package storage

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sync"

	"golang.org/x/sys/unix"
)

// DatabaseRuntimeLock coordinates a live app.Run process with offline
// operations that may rewrite active firewall leases.
type DatabaseRuntimeLock struct {
	file *os.File
	once sync.Once
	err  error
}

// DatabaseRuntimeLockPath returns the shared sidecar path that both runtime
// and offline lease-rewrite callers must lock.
func DatabaseRuntimeLockPath(databasePath string) (string, error) {
	if !filepath.IsAbs(databasePath) {
		return "", fmt.Errorf("SQLite path must be absolute")
	}
	clean := filepath.Clean(databasePath)
	if resolved, err := filepath.EvalSymlinks(clean); err == nil {
		return resolved + ".runtime.lock", nil
	} else if !os.IsNotExist(err) {
		return "", fmt.Errorf("resolve SQLite path for runtime lock: %w", err)
	}
	parent, err := filepath.EvalSymlinks(filepath.Dir(clean))
	if err == nil {
		return filepath.Join(parent, filepath.Base(clean)) + ".runtime.lock", nil
	}
	if !os.IsNotExist(err) {
		return "", fmt.Errorf("resolve SQLite directory for runtime lock: %w", err)
	}
	return clean + ".runtime.lock", nil
}

// AcquireDatabaseRuntimeLock acquires a non-blocking exclusive lock for the
// database. The lock file is deliberately retained after Close so concurrent
// open file descriptions cannot lock different inodes for the same path.
func AcquireDatabaseRuntimeLock(databasePath string) (*DatabaseRuntimeLock, error) {
	if err := os.MkdirAll(filepath.Dir(databasePath), 0o700); err != nil {
		return nil, fmt.Errorf("create database lock directory: %w", err)
	}
	path, err := DatabaseRuntimeLockPath(databasePath)
	if err != nil {
		return nil, err
	}
	file, err := os.OpenFile(path, os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return nil, fmt.Errorf("open database runtime lock: %w", err)
	}
	if err := unix.Flock(int(file.Fd()), unix.LOCK_EX|unix.LOCK_NB); err != nil {
		file.Close()
		return nil, fmt.Errorf("database is already locked for runtime or rewrite: %w", err)
	}
	return &DatabaseRuntimeLock{file: file}, nil
}

func (lock *DatabaseRuntimeLock) Close() error {
	if lock == nil || lock.file == nil {
		return nil
	}
	lock.once.Do(func() {
		unlockErr := unix.Flock(int(lock.file.Fd()), unix.LOCK_UN)
		closeErr := lock.file.Close()
		lock.err = errors.Join(unlockErr, closeErr)
	})
	return lock.err
}
