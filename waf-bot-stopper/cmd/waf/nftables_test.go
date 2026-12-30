package main

import (
	"context"
	"log"
	"net/netip"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"
)

func TestStartNFTablesValidatesSet(t *testing.T) {
	if _, err := startNFTables(context.Background(), "waf", "bad;flush", 1); err == nil {
		t.Fatal("invalid set name accepted")
	}
}

func TestStartNFTablesValidatesTable(t *testing.T) {
	if _, err := startNFTables(context.Background(), "bad;flush", "blocked_v4", 1); err == nil {
		t.Fatal("invalid table name accepted")
	}
}

func TestStartNFTablesUsesSafeIPv4ArgsAndStops(t *testing.T) {
	dir := t.TempDir()
	logPath := filepath.Join(dir, "argv")
	nftPath := filepath.Join(dir, "nft")
	script := "#!/bin/sh\nprintf '%s\\n' \"$@\" >> \"$NFT_LOG\"\n"
	if err := os.WriteFile(nftPath, []byte(script), 0o700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", dir)
	t.Setenv("NFT_LOG", logPath)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	addBan, err := startNFTables(ctx, "web_filter", "blocked_v4", 1)
	if err != nil {
		t.Fatal(err)
	}
	addBan(netip.MustParseAddr("192.0.2.7"), 30*time.Second)
	want := []string{"add", "element", "inet", "web_filter", "blocked_v4", "{", "192.0.2.7", "timeout", "30s", "}"}
	deadline := time.Now().Add(time.Second)
	var args []string
	for time.Now().Before(deadline) {
		got, _ := os.ReadFile(logPath)
		args = strings.Fields(string(got))
		if reflect.DeepEqual(args, want) {
			return
		}
		time.Sleep(time.Millisecond)
	}
	t.Fatalf("nft argv = %#v, want %#v", args, want)
}

func TestStartNFTablesQueueOverflowDropsBan(t *testing.T) {
	dir := t.TempDir()
	logPath, releasePath, warningPath := filepath.Join(dir, "argv"), filepath.Join(dir, "release"), filepath.Join(dir, "warnings")
	nftPath := filepath.Join(dir, "nft")
	script := "#!/bin/sh\nprintf '%s\\n' \"$@\" >> \"$NFT_LOG\"\nwhile [ ! -f \"$NFT_RELEASE\" ]; do /bin/sleep 0.01; done\n"
	if err := os.WriteFile(nftPath, []byte(script), 0o700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", dir)
	t.Setenv("NFT_LOG", logPath)
	t.Setenv("NFT_RELEASE", releasePath)
	warnings, err := os.Create(warningPath)
	if err != nil {
		t.Fatal(err)
	}
	oldLog := log.Writer()
	log.SetOutput(warnings)
	defer func() {
		log.SetOutput(oldLog)
		_ = warnings.Close()
	}()

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	addBan, err := startNFTables(ctx, "web_filter", "blocked_v4", 1)
	if err != nil {
		t.Fatal(err)
	}
	addBan(netip.MustParseAddr("192.0.2.1"), time.Minute)
	deadline := time.Now().Add(time.Second)
	for time.Now().Before(deadline) {
		args, _ := os.ReadFile(logPath)
		if strings.Contains(string(args), "192.0.2.1") {
			break
		}
		time.Sleep(time.Millisecond)
	}
	addBan(netip.MustParseAddr("192.0.2.2"), time.Minute)
	addBan(netip.MustParseAddr("192.0.2.3"), time.Minute)
	logs, _ := os.ReadFile(warningPath)
	if !strings.Contains(string(logs), "nftables queue full for 192.0.2.3") {
		t.Fatalf("overflow was not logged: %s", logs)
	}
	if err := os.WriteFile(releasePath, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	deadline = time.Now().Add(time.Second)
	for time.Now().Before(deadline) {
		args, _ := os.ReadFile(logPath)
		if strings.Contains(string(args), "192.0.2.1") && strings.Contains(string(args), "192.0.2.2") {
			if strings.Contains(string(args), "192.0.2.3") {
				t.Fatalf("overflow IP reached nft: %s", args)
			}
			cancel()
			return
		}
		time.Sleep(time.Millisecond)
	}
	cancel()
	args, _ := os.ReadFile(logPath)
	t.Fatalf("queued bans were not processed: %s", args)
}
