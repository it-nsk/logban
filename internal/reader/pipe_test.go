package reader

import (
	"context"
	"fmt"
	"os"
	"strings"
	"testing"
)

func TestPipeReaderHelper(t *testing.T) {
	if os.Getenv("LOGBAN_PIPE_HELPER") != "1" {
		return
	}
	if os.Args[len(os.Args)-1] != "arg with spaces" {
		fmt.Fprintln(os.Stdout, "argv-mismatch")
		os.Exit(29)
	}
	fmt.Fprintln(os.Stdout, "203.0.113.1 /login")
	if os.Getenv("LOGBAN_PIPE_HELPER_FAIL") == "1" {
		os.Exit(23)
	}
	os.Exit(0)
}

func TestPipeStreamsArgvAndReturnsExplicitEOF(t *testing.T) {
	t.Setenv("LOGBAN_PIPE_HELPER", "1")
	executable, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	pipe, err := NewPipe("events", []string{executable, "-test.run=^TestPipeReaderHelper$", "arg with spaces"})
	if err != nil {
		t.Fatal(err)
	}
	lines := make(chan Line, 8)
	err = pipe.Run(context.Background(), lines)
	if err == nil || !strings.Contains(err.Error(), "reached EOF without a checkpoint") || !strings.Contains(err.Error(), "manual restart may replay or lose records") {
		t.Fatalf("pipe EOF error = %v", err)
	}
	line := <-lines
	if line.Source != "events" || line.Text != "203.0.113.1 /login" {
		t.Fatalf("pipe line = %+v", line)
	}
}

func TestPipeReturnsCommandExitErrorWithoutRestart(t *testing.T) {
	t.Setenv("LOGBAN_PIPE_HELPER", "1")
	t.Setenv("LOGBAN_PIPE_HELPER_FAIL", "1")
	executable, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	pipe, err := NewPipe("events", []string{executable, "-test.run=^TestPipeReaderHelper$", "arg with spaces"})
	if err != nil {
		t.Fatal(err)
	}
	err = pipe.Run(context.Background(), make(chan Line, 8))
	if err == nil || !strings.Contains(err.Error(), "exited with error") || !strings.Contains(err.Error(), "no checkpoint") {
		t.Fatalf("pipe exit error = %v", err)
	}
}
