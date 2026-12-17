// Package app assembles the daemon components and manages their lifecycle.
package app

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"os"
	"os/user"
	"strconv"
	"strings"
	"time"

	"github.com/it-nsk/logban/internal/action"
	"github.com/it-nsk/logban/internal/blockmanager"
	"github.com/it-nsk/logban/internal/blockpolicy"
	"github.com/it-nsk/logban/internal/challengeadmin"
	"github.com/it-nsk/logban/internal/config"
	"github.com/it-nsk/logban/internal/configservice"
	"github.com/it-nsk/logban/internal/control"
	"github.com/it-nsk/logban/internal/engine"
	"github.com/it-nsk/logban/internal/metrics"
	"github.com/it-nsk/logban/internal/parser"
	"github.com/it-nsk/logban/internal/reader"
	"github.com/it-nsk/logban/internal/request"
	"github.com/it-nsk/logban/internal/softblock"
	"github.com/it-nsk/logban/internal/softfeed"
	"github.com/it-nsk/logban/internal/storage"
	"github.com/it-nsk/logban/internal/webcontrol"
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

func Run(ctx context.Context, opts RunOptions, logger *slog.Logger) (runErr error) {
	configBytes, err := os.ReadFile(opts.Config)
	if err != nil {
		return fmt.Errorf("read config %q: %w", opts.Config, err)
	}
	trimmed := strings.TrimSpace(string(configBytes))
	if trimmed != "" && trimmed[0] != '{' {
		return runYAML09(ctx, opts, logger, configBytes)
	}
	ctx, stop := context.WithCancelCause(ctx)
	defer stop(nil)
	defer func() {
		if runErr == nil && context.Cause(ctx) == ErrConfigRestart {
			runErr = ErrConfigRestart
		}
	}()
	cfg, err := config.LoadLegacyWithLogFile(opts.Config, opts.LogFile)
	if err != nil {
		return err
	}
	switch cfg.BlockMode {
	case config.BlockModeDryRun, config.BlockModeNFTables, config.BlockModeIPTables, config.BlockModeSoftBlock, config.BlockModeHybrid:
	default:
		return fmt.Errorf("unsupported block_mode %q", cfg.BlockMode)
	}
	if opts.FromStart {
		cfg.StartPosition = string(reader.StartAtBeginning)
	}
	rulesBySource := make(map[string][]engine.LegacyRule, len(cfg.LogSources))
	journalSources := make(map[string]bool)
	parsersBySource := make(map[string]parser.Parser, len(cfg.LogSources))
	ruleSource := make(map[string]string, len(cfg.Engine.Rules))
	ruleActions := make(map[string]string, len(cfg.Engine.Rules))
	for _, configuredRule := range cfg.Engine.Rules {
		// Disabled presets remain visible and editable in the web interface, but
		// must not make the daemon open an optional log file. This lets the
		// production profile ship SSH/netfilter presets safely on hosts where
		// those logs are not enabled yet.
		if configuredRule.ExplicitlyDisabled {
			continue
		}
		rule := engine.LegacyRule{
			ID: configuredRule.ID, Type: configuredRule.Type, Disabled: configuredRule.ExplicitlyDisabled, LogSource: configuredRule.LogSource, IgnoreIPs: configuredRule.IgnoreIPs,
			PathRegex:  configuredRule.PathRegex,
			QueryRegex: configuredRule.QueryRegex, Statuses: configuredRule.Statuses, UniqueBy: configuredRule.UniqueBy,
			Window: configuredRule.Window, Threshold: configuredRule.Threshold,
			GroupBy: engine.GroupField(configuredRule.GroupBy),
		}
		rulesBySource[configuredRule.LogSource] = append(rulesBySource[configuredRule.LogSource], rule)
		ruleSource[configuredRule.ID] = configuredRule.LogSource
		ruleActions[configuredRule.ID] = config.EffectiveRuleAction(cfg.BlockMode, configuredRule)
	}
	liveTail := cfg.StartPosition == string(reader.StartAtEnd)
	ruleEngines := make(map[string]*engine.LegacyEngine, len(cfg.LogSources))
	softSources := make(map[string]bool)
	softSiteBySource := make(map[string]string)
	for _, site := range cfg.SoftBlock.Sites {
		for _, sourceID := range site.LogSources {
			softSources[sourceID] = true
			softSiteBySource[sourceID] = site.ID
		}
	}
	var revisions []string
	for _, source := range cfg.LogSources {
		sourceParser, err := parser.NewWithOriginRequirement(source.Format, source.LogFormat, config.UsesSoftBlock(cfg) && softSources[source.ID])
		if err != nil {
			return fmt.Errorf("initialize parser for log source %q: %w", source.ID, err)
		}
		journalSources[source.ID] = source.Format == config.LogFormatJournal
		if source.JournalParsers != nil {
			sourceParser, err = parser.NewJournal(source.JournalParsers)
			if err != nil {
				return err
			}
		}
		parsersBySource[source.ID] = sourceParser
		if len(rulesBySource[source.ID]) == 0 {
			continue
		}
		ruleEngine, err := engine.NewLegacyEngineWithOptions(rulesBySource[source.ID], engine.LegacyOptions{
			LiveClock: liveTail, IgnoreIPs: cfg.Engine.IgnoreIPs,
		})
		if err != nil {
			return fmt.Errorf("initialize rule engine for log source %q: %w", source.ID, err)
		}
		if liveTail {
			ruleEngine.AdvanceWallClock(time.Now())
		}
		ruleEngines[source.ID] = ruleEngine
		revisions = append(revisions, ruleEngine.RuleRevisions()...)
	}
	blockPolicy, err := blockpolicy.New(cfg.BlockDuration)
	if err != nil {
		return fmt.Errorf("initialize block policy: %w", err)
	}
	var blockAction action.Action = action.DryRun{}
	if config.UsesFirewall(cfg) || hasCustomActions(cfg) {
		backends := make(map[string]action.Action, 2)
		all := make([]action.Action, 0, 2)
		if config.UsesNFTables(cfg) {
			backend := &action.NFTables{BlockTCPPorts: cfg.BlockTCPPorts}
			backends[config.RuleActionNFTables], all = backend, append(all, backend)
		}
		if config.UsesIPTables(cfg) {
			backend := &action.IPTables{BlockTCPPorts: cfg.BlockTCPPorts}
			backends[config.RuleActionIPTables], all = backend, append(all, backend)
		}
		byRule := make(map[string]action.Action, len(ruleActions))
		for ruleID, actionName := range ruleActions {
			byRule[ruleID] = backends[actionName]
			if actionName == config.RuleActionCustom {
				for _, rule := range cfg.Engine.Rules {
					if rule.ID == ruleID {
						byRule[ruleID] = action.Custom{Command: rule.Command}
						break
					}
				}
			}
			if strings.HasPrefix(actionName, "custom:") {
				customID := strings.TrimPrefix(actionName, "custom:")
				for _, configured := range cfg.CustomActions {
					if configured.ID == customID {
						byRule[ruleID] = action.Custom{Command: configured.Command}
						break
					}
				}
			}
		}
		if backends[config.RuleActionNFTables] != nil {
			byRule["manual"] = backends[config.RuleActionNFTables]
		} else if backends[config.RuleActionIPTables] != nil {
			byRule["manual"] = backends[config.RuleActionIPTables]
		}
		blockAction = action.Router{ByRule: byRule, All: all}
	}
	analysisConfigID := engine.AnalysisConfigID(revisions)
	runtimeLock, err := storage.AcquireDatabaseRuntimeLock(cfg.DatabasePath)
	if err != nil {
		return fmt.Errorf("lock database runtime: %w", err)
	}
	defer func() {
		if err := runtimeLock.Close(); err != nil {
			logger.Error("release database runtime lock", "error", err)
		}
	}()
	database, err := storage.Open(cfg.DatabasePath)
	if err != nil {
		return fmt.Errorf("initialize SQLite storage: %w", err)
	}
	defer func() {
		if err := database.Close(); err != nil {
			logger.Error("close SQLite storage", "error", err)
		}
	}()
	manager, err := blockmanager.New(blockPolicy, cfg.BlockDuration, blockAction, database)
	if err != nil {
		return err
	}
	ruleBlockDurations := make(map[string]time.Duration)
	permanentRuleBlocks := make(map[string]bool)
	repeatRuleBlocks := make(map[string]blockmanager.RepeatRule)
	for _, rule := range cfg.Engine.Rules {
		if rule.BlockDuration != 0 {
			ruleBlockDurations[rule.ID] = rule.BlockDuration
		}
		if rule.BlockPermanent {
			permanentRuleBlocks[rule.ID] = true
		}
		if rule.RepeatBlockMultiplier > 1 && rule.RepeatBlockMaxDuration > 0 {
			repeatRuleBlocks[rule.ID] = blockmanager.RepeatRule{Multiplier: rule.RepeatBlockMultiplier, Maximum: rule.RepeatBlockMaxDuration}
		}
	}
	manager.SetRuleDurations(ruleBlockDurations, permanentRuleBlocks)
	manager.SetRepeatRules(repeatRuleBlocks)
	manager.SetRuleActions(ruleActions)
	if err := database.BackfillBlockHistoryActions(ctx, ruleActions); err != nil {
		return fmt.Errorf("backfill block action history: %w", err)
	}
	isFirewallWhitelisted := func(ip netip.Addr, ruleID string) bool {
		if ruleActions[ruleID] != config.RuleActionNFTables && ruleActions[ruleID] != config.RuleActionIPTables {
			for _, ruleEngine := range ruleEngines {
				if ruleEngine.IsIgnoredIP(ip) {
					return true
				}
			}
			return false
		}
		if source := ruleSource[ruleID]; source != "" {
			if ruleEngine := ruleEngines[source]; ruleEngine != nil {
				return ruleEngine.IsIgnoredForRule(ip, ruleID)
			}
		}
		for _, ruleEngine := range ruleEngines {
			if ruleEngine.IsIgnoredIP(ip) {
				return true
			}
		}
		return false
	}
	manager.SetWhitelist(isFirewallWhitelisted)
	if config.UsesFirewall(cfg) {
		result, err := manager.Reconcile(ctx, time.Now())
		if err != nil {
			logger.Error("reconcile managed firewall blocks", "error", err)
		} else {
			logger.Info("reconciled managed firewall blocks", "imported", result.Imported, "removed", result.Removed, "active", result.Active)
			if err := manager.RemoveConfiguredWhitelist(ctx, func(result action.Result) { logBlockResult(logger, result, false) }); err != nil {
				logger.Error("remove whitelisted firewall blocks", "error", err)
			}
		}
	} else if err := manager.Cleanup(ctx, time.Now()); err != nil {
		return fmt.Errorf("prune expired block records: %w", err)
	}
	var softManager *softblock.Manager
	var softFeedPath string
	softFeedGroupID := -1
	var softFeedEpoch string
	softFeedEnabled := config.UsesSoftBlock(cfg) || envValue("LOGBAN_SOFT_BLOCK_ENABLED", "ANTIDDOS_SOFT_BLOCK_ENABLED") == "1"
	softManager, err = softblock.New(blockPolicy, database, softfeed.MaxDecisions)
	if err != nil {
		return err
	}
	if err := softManager.Configure(cfg); err != nil {
		return err
	}
	configDocument, err := (&configservice.Service{Path: opts.Config}).Read()
	if err != nil {
		return fmt.Errorf("read soft-block config revision: %w", err)
	}
	if err := softManager.SetConfigRevision(configDocument.Revision); err != nil {
		return err
	}
	if err := softManager.Restore(ctx, cfg, time.Now(), func(ip netip.Addr, ruleID string) bool {
		if source := ruleSource[ruleID]; source != "" {
			if ruleEngine := ruleEngines[source]; ruleEngine != nil {
				return ruleEngine.IsIgnoredForRule(ip, ruleID)
			}
		}
		for _, ruleEngine := range ruleEngines {
			if ruleEngine.IsIgnoredIP(ip) {
				return true
			}
		}
		return false
	}); err != nil {
		return fmt.Errorf("restore soft-block decisions: %w", err)
	}
	if softFeedEnabled {
		softFeedPath = opts.SoftFeedSocketPath
		if softFeedPath == "" {
			softFeedPath = softfeed.DefaultSocketPath
		}
		if opts.SoftFeedSocketGroupID != nil {
			softFeedGroupID = *opts.SoftFeedSocketGroupID
		} else {
			group, lookupErr := user.LookupGroup("logban-soft-feed")
			if lookupErr != nil {
				group, lookupErr = user.LookupGroup("antiddos-soft-feed")
			}
			if lookupErr != nil {
				return fmt.Errorf("lookup logban-soft-feed group: %w", lookupErr)
			}
			softFeedGroupID, err = strconv.Atoi(group.Gid)
			if err != nil {
				return fmt.Errorf("parse logban-soft-feed GID: %w", err)
			}
		}
		softFeedEpoch, err = softfeed.NewEpoch()
		if err != nil {
			return err
		}
	}
	localErrors := make(chan error, 2)
	localCtx, cancelLocal := context.WithCancel(ctx)
	localServers := 0
	defer func() {
		cancelLocal()
		for range localServers {
			<-localErrors
		}
	}()
	if config.UsesFirewall(cfg) && opts.ControlSocketPath != "" {
		localServers++
		go func() {
			localErrors <- control.Serve(localCtx, opts.ControlSocketPath, manager)
		}()
	}
	if opts.WebSocketPath != "" {
		webConfig, err := (&configservice.Service{Path: opts.Config}).Read()
		if err != nil {
			return fmt.Errorf("read web configuration revision: %w", err)
		}
		webReader, err := storage.OpenReader(cfg.DatabasePath)
		if err != nil {
			return fmt.Errorf("open web statistics reader: %w", err)
		}
		defer webReader.Close()
		ready := make(chan struct{})
		service := &webcontrol.Service{
			Ready:           ready,
			Config:          &configservice.Service{Path: opts.Config},
			LogFileOverride: opts.LogFile,
			Stats:           webReader,
			Challenge:       &challengeadmin.Client{},
			Status:          webcontrol.Status{ConfigRevision: webConfig.Revision, StartedAt: time.Now(), BlockMode: cfg.BlockMode},
			Reconcile:       manager.ReconcileFirewall,
			Unblock:         manager.Unblock,
			ManualBlock:     manager.ManualBlock,
			OnConfigSaved: func(ctx context.Context, document configservice.Document) error {
				manager.SetWhitelist(whitelistFromDocument(document))
				if !config.UsesFirewall(cfg) {
					return nil
				}
				return manager.RemoveConfiguredWhitelist(ctx, func(result action.Result) { logBlockResult(logger, result, false) })
			},
		}
		if !opts.Once && envValue("LOGBAN_AUTO_APPLY", "ANTIDDOS_AUTO_APPLY") == "1" {
			service.ApplyConfig = func() { stop(ErrConfigRestart) }
		}
		localServers++
		go func() {
			localErrors <- webcontrol.Serve(localCtx, opts.WebSocketPath, service)
		}()
		// A refused socket must fail startup instead of hanging until systemd
		// times out. The deferred shutdown waits only for unconsumed results.
		select {
		case <-ready:
		case err := <-localErrors:
			localServers--
			if err == nil {
				return errors.New("local API stopped during startup")
			}
			return fmt.Errorf("local API startup: %w", err)
		case <-localCtx.Done():
			return localCtx.Err()
		}
	}
	if softFeedEnabled {
		localServers++
		go func() {
			localErrors <- softfeed.ServeWithGroup(localCtx, softFeedPath, softManager, softFeedEpoch, softFeedGroupID)
		}()
	}
	type follower interface {
		Run(context.Context, chan<- reader.Line) error
		Close()
	}
	followers := make([]follower, 0, len(cfg.LogSources))
	configuredSources := make(map[string]bool)
	for _, rule := range cfg.Engine.Rules {
		// Disabled rules still collect traffic statistics for the source.
		configuredSources[rule.LogSource] = true
	}
	for _, source := range cfg.LogSources {
		if !configuredSources[source.ID] {
			continue
		}
		if source.Format == config.LogFormatJournal {
			followers = append(followers, reader.NewJournal(source.ID, logger, opts.Once))
			continue
		}
		for _, physicalPath := range source.Paths {
			follower, err := reader.Open(reader.Options{
				Source: source.ID, Path: physicalPath,
				StartPosition: reader.StartPosition(cfg.StartPosition), Once: opts.Once,
			}, logger)
			if err != nil {
				for _, opened := range followers {
					opened.Close()
				}
				return err
			}
			followers = append(followers, follower)
		}
	}
	if len(followers) == 0 {
		if opts.Once {
			return fmt.Errorf("no enabled rules")
		}
		logger.Warn("No active log sources; monitoring is paused. Add a source and enable a rule.")
	}

	readerCtx, cancelReader := context.WithCancel(ctx)
	defer cancelReader()
	lines := make(chan reader.Line, lineBufferSize*len(followers))
	readerDone := make(chan error, len(followers))
	for _, stream := range followers {
		go func(follower follower) { readerDone <- follower.Run(readerCtx, lines) }(stream)
	}

	logAttributes := []any{
		"database_file", cfg.DatabasePath,
		"start_position", cfg.StartPosition,
		"block_mode", cfg.BlockMode,
		"block_duration", cfg.BlockDuration,
		"block_tcp_ports", cfg.BlockTCPPorts,
		"rules", len(cfg.Engine.Rules),
		"analysis_config_id", analysisConfigID,
	}
	if len(cfg.LogSources) == 1 {
		logAttributes = append([]any{"log_file", cfg.LogSources[0].Path}, logAttributes...)
	} else {
		sources := make(map[string]map[string]string, len(cfg.LogSources))
		for _, source := range cfg.LogSources {
			sources[source.ID] = map[string]string{"path": source.Path, "format": source.Format}
		}
		logAttributes = append([]any{"log_sources", sources}, logAttributes...)
	}
	// Type=notify makes systemctl restart wait for the control socket and
	// all configured log sources. Standalone runs have no notification socket.
	if socket := os.Getenv("NOTIFY_SOCKET"); socket != "" {
		conn, err := net.DialUnix("unixgram", nil, &net.UnixAddr{Name: socket, Net: "unixgram"})
		if err != nil {
			return fmt.Errorf("connect to systemd notification socket: %w", err)
		}
		_, err = conn.Write([]byte("READY=1"))
		_ = conn.Close()
		if err != nil {
			return fmt.Errorf("notify systemd of readiness: %w", err)
		}
	}
	logger.Info("service started", logAttributes...)
	statistics := runStatistics{}
	metricCollector := metrics.NewCollector()
	metricsTicker := time.NewTicker(metrics.SampleInterval)
	defer metricsTicker.Stop()
	blockCleanupCtx, cancelBlockCleanup := context.WithCancel(ctx)
	blockCleanupDone := make(chan struct{})
	go func() {
		defer close(blockCleanupDone)
		ticker := time.NewTicker(time.Minute)
		defer ticker.Stop()
		for {
			select {
			case <-blockCleanupCtx.Done():
				return
			case now := <-ticker.C:
				if config.UsesFirewall(cfg) {
					if _, err := manager.Reconcile(blockCleanupCtx, now); err != nil {
						logger.Error("reconcile managed firewall blocks", "error", err)
					} else if err := manager.RemoveConfiguredWhitelist(blockCleanupCtx, func(result action.Result) { logBlockResult(logger, result, false) }); err != nil {
						logger.Error("remove whitelisted firewall blocks", "error", err)
					}
				} else if err := manager.Cleanup(blockCleanupCtx, now); err != nil {
					logger.Error("prune expired block records", "error", err)
				}
				if err := softManager.Cleanup(blockCleanupCtx, now); err != nil {
					logger.Error("prune expired soft-block decisions", "error", err)
				}
			}
		}
	}()
	defer func() { cancelBlockCleanup(); <-blockCleanupDone }()
	var expiryTicker *time.Ticker
	var expiryTick <-chan time.Time
	if liveTail {
		expiryTicker = time.NewTicker(time.Second)
		expiryTick = expiryTicker.C
		defer expiryTicker.Stop()
	}
	defer func() {
		logger.Info(
			"service stopped",
			"lines_read", statistics.linesRead,
			"parsed_requests", statistics.parsedRequests,
			"parse_failures", statistics.parseFailures,
			"matching_requests", statistics.matchingRequests,
			"engine_processed_requests", statistics.engineProcessedRequests,
			"evaluated_matching_requests", statistics.evaluatedMatchingRequests,
			"late_events", statistics.lateEvents,
			"late_matching_requests", statistics.lateMatchingRequests,
			"violating_requests", statistics.violatingRequests,
			"violating_evaluations", statistics.violatingEvaluations,
			"emitted_detections", statistics.emittedDetections,
			"threshold_detections", statistics.thresholdDetections,
			"unprocessed_lines", statistics.unprocessedLines,
			"incomplete", statistics.incomplete,
		)
	}()

	processEvent := func(ruleEngine *engine.LegacyEngine, event request.LegacyEvent) (bool, error) {
		if ruleEngine == nil {
			return false, nil
		}
		if ruleEngine.IsIgnored(event) {
			return ruleEngine.Matches(event), nil
		}
		if ruleEngine.IsLate(event.Timestamp) {
			statistics.lateEvents++
			matched := ruleEngine.Matches(event)
			if matched {
				statistics.lateMatchingRequests++
			}
			if statistics.lateEvents == 1 {
				logger.Warn("late request excluded from rule windows", "timestamp", event.Timestamp)
			}
			return matched, nil
		}

		statistics.engineProcessedRequests++
		evaluations, matched, err := ruleEngine.ProcessWithMatch(event)
		if err != nil {
			return matched, err
		}
		if matched {
			statistics.evaluatedMatchingRequests++
		}
		violating := false
		for _, evaluation := range evaluations {
			if evaluation.Violated {
				violating = true
				statistics.violatingEvaluations++
			}
			if evaluation.Detection == nil {
				continue
			}
			detectionID, err := database.RecordLegacyDetectionID(context.Background(), *evaluation.Detection, event)
			if err != nil {
				return matched, fmt.Errorf("persist detection: %w", err)
			}
			statistics.emittedDetections++
			statistics.thresholdDetections++
			logLegacyDetection(logger, analysisConfigID, *evaluation.Detection)
			actionName := ruleActions[evaluation.Detection.RuleID]
			if actionName == config.RuleActionSoftBlock {
				detection := *evaluation.Detection
				detection.SiteID = softSiteBySource[detection.LogSource]
				outcome, err := softManager.Process(ctx, detection, time.Now())
				logger.Info("soft-block decision result", "outcome", outcome, "site", detection.SiteID, "rule", detection.RuleID, "ip", detection.GroupValue)
				if err != nil {
					logger.Error("persist soft-block decision", "rule", detection.RuleID, "error", err)
				}
			} else if actionName == config.RuleActionNFTables || actionName == config.RuleActionIPTables || actionName == config.RuleActionCustom || strings.HasPrefix(actionName, "custom:") {
				result, err := manager.ProcessLegacyDetection(ctx, *evaluation.Detection, time.Now(), detectionID)
				logBlockResult(logger, result, false)
				if err != nil {
					logger.Error("persist active block", "ip", result.IP, "error", err)
				}
			} else if actionName == config.RuleActionDryRun {
				result, err := manager.Observe(ctx, *evaluation.Detection, time.Now())
				logBlockResult(logger, result, true)
				if err != nil {
					logger.Error("persist observed block", "ip", result.IP, "error", err)
				}
			}
		}
		if violating {
			statistics.violatingRequests++
		}
		return matched, nil
	}
	var processingError error
	readersRemaining := len(followers)
	var idleDone <-chan struct{}
	if readersRemaining == 0 {
		idleDone = ctx.Done()
	}
readLoop:
	for {
		// An idle daemon must still serve the configuration socket and accept its first rule.
		if len(followers) > 0 && readersRemaining == 0 && len(lines) == 0 {
			break
		}
		select {
		case <-idleDone:
			break readLoop
		case line := <-lines:
			statistics.linesRead++
			if opts.PrintLines && !journalSources[line.Source] {
				fmt.Fprintln(os.Stdout, line.Text)
			}

			sourceParser := parsersBySource[line.Source]
			event, err := sourceParser.Parse(line.Text)
			if journalSources[line.Source] {
				// Unrelated system records are normal. Never log the JSON envelope
				// or echo it back into journald through the service's stdout.
				if parser.IsIgnored(err) {
					continue
				}
				line.Text = event.RawLine
			}
			if err != nil {
				statistics.parseFailures++
				if opts.PrintEvents {
					logger.Warn("request parse failed", "error", err)
				}
				continue
			}
			event.RawLine = line.Text
			statistics.parsedRequests++
			ruleEngine := ruleEngines[line.Source]
			if opts.PrintEvents {
				logRequestEvent(logger, event)
			}
			matches, err := processEvent(ruleEngine, event)
			if matches {
				statistics.matchingRequests++
			}
			metricCollector.Add(line.Source, event, matches)
			if err != nil {
				processingError = fmt.Errorf("process request: %w", err)
				break readLoop
			}
		case <-metricsTicker.C:
			if err := metricCollector.Flush(context.Background(), database); err != nil {
				processingError = fmt.Errorf("persist traffic statistics: %w", err)
				break readLoop
			}
		case now := <-expiryTick:
			for _, ruleEngine := range ruleEngines {
				ruleEngine.AdvanceWallClock(now)
			}
		case readerErr := <-readerDone:
			readersRemaining--
			if readerErr != nil && processingError == nil {
				processingError = readerErr
				statistics.incomplete = true
				cancelReader()
			}
		case serverErr := <-localErrors:
			localServers--
			if serverErr != nil {
				processingError = fmt.Errorf("local API socket: %w", serverErr)
				break readLoop
			}
		}
	}

	if processingError != nil {
		statistics.incomplete = true
		cancelReader()
		for readersRemaining > 0 {
			select {
			case <-readerDone:
				readersRemaining--
			case <-lines:
				statistics.unprocessedLines++
			}
		}
		for len(lines) > 0 {
			<-lines
			statistics.unprocessedLines++
		}
	}
	if err := metricCollector.Flush(context.Background(), database); err != nil {
		statistics.incomplete = true
		if processingError == nil {
			processingError = fmt.Errorf("persist final traffic statistics: %w", err)
		} else {
			logger.Error("persist final traffic statistics", "error", err)
		}
	}
	for _, ruleEngine := range ruleEngines {
		ruleEngine.Cleanup()
	}
	if processingError != nil {
		return processingError
	}
	if statistics.lateEvents > 0 {
		logger.Warn("analysis excluded late requests", "late_events", statistics.lateEvents, "late_matching_requests", statistics.lateMatchingRequests)
	}
	return nil
}

func envValue(primary, legacy string) string {
	if value := os.Getenv(primary); value != "" {
		return value
	}
	return os.Getenv(legacy)
}

func whitelistFromDocument(document configservice.Document) func(netip.Addr, string) bool {
	parse := func(values []string) []netip.Prefix {
		prefixes := make([]netip.Prefix, 0, len(values))
		for _, value := range values {
			if prefix, err := netip.ParsePrefix(value); err == nil {
				prefixes = append(prefixes, prefix.Masked())
			} else if ip, err := netip.ParseAddr(value); err == nil {
				prefixes = append(prefixes, netip.PrefixFrom(ip.Unmap(), ip.Unmap().BitLen()))
			}
		}
		return prefixes
	}
	global := parse(document.IgnoreIPs)
	byRule := make(map[string][]netip.Prefix, len(document.Rules))
	for _, rule := range document.Rules {
		byRule[rule.ID] = parse(rule.IgnoreIPs)
	}
	return func(ip netip.Addr, ruleID string) bool {
		ip = ip.Unmap()
		for _, prefix := range global {
			if prefix.Contains(ip) {
				return true
			}
		}
		for _, prefix := range byRule[ruleID] {
			if prefix.Contains(ip) {
				return true
			}
		}
		return false
	}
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

func logRequestEvent(logger *slog.Logger, event request.LegacyEvent) {
	responseBytes := any("-")
	if event.ResponseBytes != nil {
		responseBytes = *event.ResponseBytes
	}

	logger.Info(
		"request parsed",
		"timestamp", event.Timestamp,
		"ip", event.IP,
		"method", event.Method,
		"path", event.Path,
		"raw_query", event.RawQuery,
		"status", event.Status,
		"response_bytes", responseBytes,
		"user_agent", event.UserAgent,
	)
}

func logLegacyDetection(logger *slog.Logger, analysisConfigID string, detection engine.LegacyDetection) {
	logger.Warn(
		"request pattern detected",
		"rule", detection.RuleID,
		"rule_revision", detection.RuleRevision,
		"analysis_config_id", analysisConfigID,
		"group_by", detection.GroupField,
		"group_value", detection.GroupValue,
		"group", detection.GroupKey,
		"event_timestamp", detection.EventTimestamp,
		"emitted_at", time.Now(),
		"count", detection.Count,
		"window", detection.Window,
		"threshold", detection.Threshold,
		"dry_run", detection.DryRun,
	)
}

func hasCustomActions(cfg config.LegacyConfig) bool {
	for _, rule := range cfg.Engine.Rules {
		if actionName := config.EffectiveRuleAction(cfg.BlockMode, rule); actionName == config.RuleActionCustom || strings.HasPrefix(actionName, "custom:") {
			return true
		}
	}
	return false
}
