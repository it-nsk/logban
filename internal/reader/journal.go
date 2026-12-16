package reader

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"
)

var errInvalidJournalCursor = errors.New("invalid journal cursor")
var errJournalCursorStore = errors.New("cannot persist journal cursor")

// journalctl can return success with an empty result for a restricted account.
// Check a system record, without exposing its contents in diagnostics.
func CheckJournal() error {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	probe, err := exec.CommandContext(ctx, "journalctl", "-q", "--no-pager", "-b", "-n", "1", "-o", "json", "_PID=1").Output()
	if err != nil || len(probe) == 0 {
		return errors.New("cannot read the system journal")
	}
	return nil
}

type Journal struct {
	source     string
	logger     *slog.Logger
	once       bool
	cursorPath string
	cursor     string
	decode     bool
}

// JournalRecord contains only the journal metadata needed for trust checks and
// timestamping. MESSAGE is kept separately in Line.Text; the JSON envelope is
// never forwarded to application code.
type JournalRecord struct {
	Timestamp string `json:"__REALTIME_TIMESTAMP"`
	Cursor    string `json:"__CURSOR"`
	UID       string `json:"_UID"`
	Unit      string `json:"_SYSTEMD_UNIT"`
	Command   string `json:"_COMM"`
	Message   string `json:"MESSAGE"`
}

func NewJournal(id string, logger *slog.Logger, once bool) *Journal {
	return &Journal{source: id, logger: logger, once: once}
}

// NewJournalUniversal follows journald with a durable cursor sidecar. The
// cursor filename is derived by the caller from the database path and source ID.
func NewJournalUniversal(id, cursorPath string, logger *slog.Logger, once bool) *Journal {
	return &Journal{source: id, logger: logger, once: once, cursorPath: cursorPath, decode: true}
}
func (*Journal) Close() {}

func (j *Journal) Run(ctx context.Context, lines chan<- Line) error {
	if j.once {
		return errors.New("journald is a live source, not a file snapshot")
	}
	for ctx.Err() == nil {
		err := j.follow(ctx, lines)
		if ctx.Err() != nil {
			break
		}
		if errors.Is(err, errInvalidJournalCursor) || errors.Is(err, errJournalCursorStore) {
			return err
		}
		// A transient journal outage must not interrupt unrelated file readers.
		j.logger.Warn("System journal disconnected; retrying", "error", err)
		select {
		case <-ctx.Done():
			return nil
		case <-time.After(10 * time.Second):
		}
	}
	return nil
}

func (j *Journal) follow(ctx context.Context, lines chan<- Line) error {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	if err := CheckJournal(); err != nil {
		return err
	}
	// Legacy mode retains its old envelope behavior. Universal mode resumes from
	// the last atomically persisted cursor, or follows from the current position.
	args := journalFollowArgs(j.cursor, j.decode, time.Now())
	if j.decode {
		cursor, err := j.loadCursor()
		if err != nil {
			return err
		}
		j.cursor = cursor
		args = journalFollowArgs(cursor, true, time.Now())
	}
	// Some versions buffer JSON when stdout is a pipe instead of a terminal.
	if _, err := exec.LookPath("stdbuf"); err == nil {
		args = append([]string{"stdbuf", "-oL"}, args...)
	}
	cmd := exec.CommandContext(ctx, args[0], args[1:]...)
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	pipe, err := cmd.StdoutPipe()
	if err != nil {
		return err
	}
	if err = cmd.Start(); err != nil {
		return err
	}
	scanner := bufio.NewScanner(pipe)
	scanner.Buffer(nil, 1<<20)
	for scanner.Scan() {
		if j.decode {
			var record JournalRecord
			if err := json.Unmarshal([]byte(scanner.Text()), &record); err != nil || record.Message == "" || record.Cursor == "" {
				j.logger.Warn("Skipping malformed system journal record")
				continue
			}
			if err := deliverJournalLine(ctx, lines, j.source, record, func() error { return j.saveCursor(record.Cursor) }); err != nil {
				return fmt.Errorf("%w for source %q: %v", errJournalCursorStore, j.source, err)
			}
			j.cursor = record.Cursor
			continue
		}
		select {
		case lines <- Line{Source: j.source, Text: scanner.Text()}:
		case <-ctx.Done():
			return nil
		}
	}
	if err := scanner.Err(); err != nil {
		cancel()
		_ = cmd.Wait()
		return err
	}
	cancel()
	waitErr := cmd.Wait()
	if j.decode && j.cursor != "" && waitErr != nil && strings.Contains(strings.ToLower(stderr.String()), "cursor") {
		return fmt.Errorf("%w for source %q", errInvalidJournalCursor, j.source)
	}
	return errors.New("journalctl stopped")
}

func deliverJournalLine(ctx context.Context, lines chan<- Line, source string, record JournalRecord, persist func() error) error {
	ack := make(chan struct{})
	select {
	case lines <- Line{Source: source, Text: record.Message, Journal: &record, JournalAck: ack}:
	case <-ctx.Done():
		return ctx.Err()
	}
	select {
	case <-ack:
		// A crash after application processing but before this durable cursor
		// update can replay the record; delivery is at-least-once, not exactly-once.
		return persist()
	case <-ctx.Done():
		return ctx.Err()
	}
}

func journalFollowArgs(cursor string, universal bool, now time.Time) []string {
	args := []string{"journalctl", "--no-pager", "-q", "-b", "-f", "-o", "json"}
	if universal {
		args = append(args, "--output-fields=MESSAGE,_UID,_SYSTEMD_UNIT,_COMM,__REALTIME_TIMESTAMP,__CURSOR")
		if cursor != "" {
			args = append(args, "--after-cursor="+cursor, "--no-tail")
		} else {
			args = append(args, "--lines=0")
		}
		return args
	}
	args = append(args, "--no-tail", "--output-fields=MESSAGE,_UID,_SYSTEMD_UNIT,_COMM,_TRANSPORT", "--since",
		fmt.Sprintf("@%d.%06d", now.Unix(), now.Nanosecond()/1000))
	return args
}

func (j *Journal) loadCursor() (string, error) {
	data, err := os.ReadFile(j.cursorPath)
	if errors.Is(err, os.ErrNotExist) {
		return "", nil
	}
	if err != nil {
		return "", fmt.Errorf("%w for source %q: %v", errJournalCursorStore, j.source, err)
	}
	cursor := strings.TrimSpace(string(data))
	if cursor == "" || strings.ContainsAny(cursor, "\r\n\x00") {
		return "", fmt.Errorf("%w for source %q", errInvalidJournalCursor, j.source)
	}
	return cursor, nil
}

func (j *Journal) saveCursor(cursor string) error {
	if cursor == "" || strings.ContainsAny(cursor, "\r\n\x00") {
		return errors.New("invalid journal cursor")
	}
	dir := filepath.Dir(j.cursorPath)
	if err := os.MkdirAll(dir, 0700); err != nil {
		return err
	}
	temp, err := os.CreateTemp(dir, ".journal-cursor-*")
	if err != nil {
		return err
	}
	tempName := temp.Name()
	defer os.Remove(tempName)
	if err := temp.Chmod(0600); err != nil {
		_ = temp.Close()
		return err
	}
	if _, err := temp.WriteString(cursor + "\n"); err != nil {
		_ = temp.Close()
		return err
	}
	if err := temp.Sync(); err != nil {
		_ = temp.Close()
		return err
	}
	if err := temp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tempName, j.cursorPath); err != nil {
		return err
	}
	directory, err := os.Open(dir)
	if err != nil {
		return err
	}
	defer directory.Close()
	return directory.Sync()
}
