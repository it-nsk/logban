package reader

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"os/exec"
	"time"
)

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
	source string
	logger *slog.Logger
	once   bool
}

func NewJournal(id string, logger *slog.Logger, once bool) *Journal {
	return &Journal{id, logger, once}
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
	// Follow all units. Restrict the fields transferred, not the set of events.
	since := time.Now()
	args := []string{"journalctl", "--no-pager", "-q", "-b", "-f", "--no-tail", "--since",
		fmt.Sprintf("@%d.%06d", since.Unix(), since.Nanosecond()/1000), "-o", "json",
		"--output-fields=MESSAGE,_UID,_SYSTEMD_UNIT,_COMM,_TRANSPORT"}
	// Some versions buffer JSON when stdout is a pipe instead of a terminal.
	if _, err := exec.LookPath("stdbuf"); err == nil {
		args = append([]string{"stdbuf", "-oL"}, args...)
	}
	cmd := exec.CommandContext(ctx, args[0], args[1:]...)
	pipe, err := cmd.StdoutPipe()
	if err != nil {
		return err
	}
	if err = cmd.Start(); err != nil {
		return err
	}
	defer func() { cancel(); _ = cmd.Wait() }()
	scanner := bufio.NewScanner(pipe)
	scanner.Buffer(nil, 1<<20)
	for scanner.Scan() {
		select {
		case lines <- Line{Source: j.source, Text: scanner.Text()}:
		case <-ctx.Done():
			return nil
		}
	}
	if err := scanner.Err(); err != nil {
		return err
	}
	return errors.New("journalctl stopped")
}
