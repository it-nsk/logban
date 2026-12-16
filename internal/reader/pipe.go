package reader

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"os/exec"
)

// Pipe streams stdout from one configured argv. It never interprets arguments
// through a shell and deliberately does not restart after exit or EOF.
type Pipe struct {
	source  string
	command []string
}

func NewPipe(source string, command []string) (*Pipe, error) {
	if source == "" || len(command) == 0 || command[0] == "" {
		return nil, errors.New("pipe source requires an ID and executable argv")
	}
	for _, arg := range command {
		if containsNUL(arg) {
			return nil, errors.New("pipe command arguments must not contain NUL")
		}
	}
	return &Pipe{source: source, command: append([]string(nil), command...)}, nil
}

func (*Pipe) Close() {}

func (pipe *Pipe) Run(ctx context.Context, lines chan<- Line) error {
	command := exec.CommandContext(ctx, pipe.command[0], pipe.command[1:]...)
	command.Stderr = io.Discard
	stdout, err := command.StdoutPipe()
	if err != nil {
		return fmt.Errorf("open pipe source %q stdout: %w", pipe.source, err)
	}
	if err := command.Start(); err != nil {
		return fmt.Errorf("start pipe source %q command %q: %w", pipe.source, pipe.command[0], err)
	}
	scanner := bufio.NewScanner(stdout)
	scanner.Buffer(nil, 1<<20)
	for scanner.Scan() {
		select {
		case lines <- Line{Source: pipe.source, Text: scanner.Text()}:
		case <-ctx.Done():
			_ = command.Wait()
			return nil
		}
	}
	scanErr := scanner.Err()
	waitErr := command.Wait()
	if ctx.Err() != nil {
		return nil
	}
	if scanErr != nil {
		return fmt.Errorf("read pipe source %q stdout: %w", pipe.source, scanErr)
	}
	if waitErr != nil {
		return fmt.Errorf("pipe source %q command %q exited with error: %w; it has no checkpoint, so a manual restart may replay or lose records", pipe.source, pipe.command[0], waitErr)
	}
	return fmt.Errorf("pipe source %q command %q reached EOF without a checkpoint; it will not restart automatically, and a manual restart may replay or lose records", pipe.source, pipe.command[0])
}

func containsNUL(value string) bool {
	for _, r := range value {
		if r == 0 {
			return true
		}
	}
	return false
}
