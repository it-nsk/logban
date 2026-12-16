package reader

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestUniversalJournalCursorSidecar(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state", "auth.cursor")
	journal := NewJournalUniversal("auth", path, nil, false)
	if cursor, err := journal.loadCursor(); err != nil || cursor != "" {
		t.Fatalf("initial cursor = %q, %v", cursor, err)
	}
	if err := journal.saveCursor("s=abc;i=12"); err != nil {
		t.Fatal(err)
	}
	if cursor, err := journal.loadCursor(); err != nil || cursor != "s=abc;i=12" {
		t.Fatalf("saved cursor = %q, %v", cursor, err)
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0600 {
		t.Fatalf("cursor mode = %o, want 600", info.Mode().Perm())
	}
	if err := os.WriteFile(path, []byte("bad\ncursor"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := journal.loadCursor(); err == nil {
		t.Fatal("multiline cursor accepted")
	}
}

func TestUniversalJournalResumeUsesCursorWithoutTimeFallback(t *testing.T) {
	now := time.Unix(1700000000, 0)
	initial := strings.Join(journalFollowArgs("", true, now), " ")
	if strings.Contains(initial, "--since") || strings.Contains(initial, "--after-cursor") || !strings.Contains(initial, "--lines=0") || strings.Contains(initial, "--no-tail") {
		t.Fatalf("initial journal args = %s", initial)
	}
	resume := strings.Join(journalFollowArgs("s=abc;i=12", true, now), " ")
	if !strings.Contains(resume, "--after-cursor=s=abc;i=12") || !strings.Contains(resume, "--no-tail") || strings.Contains(resume, "--since") || strings.Contains(resume, "--lines=0") {
		t.Fatalf("resume args = %s", resume)
	}
	legacy := strings.Join(journalFollowArgs("", false, now), " ")
	if !strings.Contains(legacy, "--since @1700000000.000000") {
		t.Fatalf("legacy args = %s", legacy)
	}
}

func TestUniversalJournalCursorWaitsForApplicationAck(t *testing.T) {
	lines := make(chan Line, 1)
	persisted := false
	done := make(chan error, 1)
	go func() {
		done <- deliverJournalLine(context.Background(), lines, "auth", JournalRecord{Cursor: "c1", Message: "Denied"}, func() error {
			persisted = true
			return nil
		})
	}()
	line := <-lines
	if line.JournalAck == nil || persisted {
		t.Fatalf("line ack=%v persisted=%v before app processing", line.JournalAck != nil, persisted)
	}
	line.JournalAck <- struct{}{}
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if !persisted {
		t.Fatal("cursor was not persisted after application acknowledgement")
	}

	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	persisted = false
	if err := deliverJournalLine(ctx, make(chan Line), "auth", JournalRecord{Cursor: "c2", Message: "Denied"}, func() error {
		persisted = true
		return nil
	}); err == nil || persisted {
		t.Fatalf("cancelled delivery err=%v persisted=%v", err, persisted)
	}
}
