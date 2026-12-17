// Package app assembles the daemon components and manages their lifecycle.
package app

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"os"

	"github.com/it-nsk/logban/internal/action"
)

const lineBufferSize = 256

var ErrConfigRestart = errors.New("applying saved configuration")

// RunOptions contains command-line choices parsed by cmd/logban.
type RunOptions struct {
	Config, LogFile                          string
	ControlSocketPath, WebSocketPath         string
	FromStart, Once, PrintLines, PrintEvents bool
	SoftFeedSocketPath                       string
	SoftFeedSocketGroupID                    *int
}

func Run(ctx context.Context, opts RunOptions, logger *slog.Logger) error {
	configBytes, err := os.ReadFile(opts.Config)
	if err != nil {
		return fmt.Errorf("read config %q: %w", opts.Config, err)
	}
	return runYAML(ctx, opts, logger, configBytes)
}

func envValue(primary, legacy string) string {
	if value := os.Getenv(primary); value != "" {
		return value
	}
	return os.Getenv(legacy)
}

func logBlockResult(logger *slog.Logger, result action.Result, dryRun bool) {
	attributes := []any{"status", result.Status, "ip", result.IP, "reason", result.Reason, "dry_run", dryRun}
	if !result.ExpiresAt.IsZero() {
		attributes = append(attributes, "expires_at", result.ExpiresAt)
	}
	if result.Err != nil {
		attributes = append(attributes, "error", result.Err)
		logger.Error("block action result", attributes...)
		return
	}
	logger.Info("block action result", attributes...)
}

type runStatistics struct {
	linesRead                 uint64
	parsedRequests            uint64
	parseFailures             uint64
	matchingRequests          uint64
	engineProcessedRequests   uint64
	evaluatedMatchingRequests uint64
	lateEvents                uint64
	lateMatchingRequests      uint64
	violatingRequests         uint64
	violatingEvaluations      uint64
	emittedDetections         uint64
	thresholdDetections       uint64
	unprocessedLines          uint64
	incomplete                bool
}
