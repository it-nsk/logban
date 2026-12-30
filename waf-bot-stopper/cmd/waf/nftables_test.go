package main

import (
	"context"
	"net/netip"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"
)

func TestStartNFTablesValidatesSet(t *testing.T) {
	if _, err := startNFTables(context.Background(), "bad;flush"); err == nil {
		t.Fatal("invalid set name accepted")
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
	addBan, err := startNFTables(ctx, "blocked_v4")
	if err != nil {
		t.Fatal(err)
	}
	addBan(netip.MustParseAddr("192.0.2.7"), 30*time.Second)
	want := []string{"add", "element", "inet", "waf", "blocked_v4", "{", "192.0.2.7", "timeout", "30s", "}"}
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
