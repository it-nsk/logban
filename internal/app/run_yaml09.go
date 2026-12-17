package app

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"os"
	"os/user"
	"sort"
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

type universalBackendFactory struct {
	nftables func([]uint16) action.Action
	iptables func([]uint16) action.Action
}

func defaultUniversalBackendFactory() universalBackendFactory {
	return universalBackendFactory{
		nftables: func(ports []uint16) action.Action {
			return &action.NFTables{BlockTCPPorts: append([]uint16(nil), ports...)}
		},
		iptables: func(ports []uint16) action.Action {
			return &action.IPTables{BlockTCPPorts: append([]uint16(nil), ports...)}
		},
	}
}

func runYAML09(ctx context.Context, opts RunOptions, logger *slog.Logger, data []byte) (runErr error) {
	return runYAML09WithBackendFactory(ctx, opts, logger, data, defaultUniversalBackendFactory())
}

func runYAML09WithBackendFactory(ctx context.Context, opts RunOptions, logger *slog.Logger, data []byte, factory universalBackendFactory) (runErr error) {
	ctx, cancelCause := context.WithCancelCause(ctx)
	defer cancelCause(nil)
	defer func() {
		if runErr == nil && context.Cause(ctx) == ErrConfigRestart {
			runErr = ErrConfigRestart
		}
	}()
	if opts.LogFile != "" {
		return fmt.Errorf("--log-file cannot be used with YAML 0.9; configure sources.<id>.path or paths")
	}
	config09, err := config.DecodeYAML09(strings.NewReader(string(data)))
	if err != nil {
		return fmt.Errorf("load YAML 0.9 config: %w", err)
	}
	if !factoryValid(factory) {
		return fmt.Errorf("YAML 0.9 firewall backend factory is incomplete")
	}
	if config09HasFirewall(config09) && opts.ControlSocketPath == "" {
		return fmt.Errorf("YAML 0.9 firewall actions require --control-socket")
	}
	definitions := make(map[string]*parser.YAML09SourceParser, len(config09.Sources))
	for sourceID, source := range config09.Sources {
		var compiled *parser.YAML09SourceParser
		if source.Type == "file" || source.Type == "pipe" {
			compiled, err = source.CompileParser(sourceID)
		} else if source.Type == "journald" {
			compiled, err = source.CompileJournalParser(sourceID)
		} else {
			err = fmt.Errorf("unsupported source type %q", source.Type)
		}
		if err != nil {
			return fmt.Errorf("initialize YAML 0.9 parser for source %q: %w", sourceID, err)
		}
		definitions[sourceID] = compiled
	}
	universalEngine, err := config09.BuildUniversalEngineWithOptions(engine.UniversalOptions{LiveClock: !opts.FromStart})
	if err != nil {
		return fmt.Errorf("initialize YAML 0.9 engine: %w", err)
	}
	canonicalConfig, err := json.Marshal(config09)
	if err != nil {
		return fmt.Errorf("encode YAML 0.9 analysis config: %w", err)
	}
	configDigest := sha256.Sum256(canonicalConfig)
	analysisConfigID := hex.EncodeToString(configDigest[:])

	policy, err := blockpolicy.New(config09.System.BlockDuration)
	if err != nil {
		return fmt.Errorf("initialize YAML 0.9 block policy: %w", err)
	}
	runtimeLock, err := storage.AcquireDatabaseRuntimeLock(config09.System.Database)
	if err != nil {
		return fmt.Errorf("lock database runtime: %w", err)
	}
	defer func() {
		if err := runtimeLock.Close(); err != nil {
			logger.Error("release database runtime lock", "error", err)
		}
	}()
	database, err := storage.Open(config09.System.Database)
	if err != nil {
		return fmt.Errorf("initialize SQLite storage: %w", err)
	}
	defer func() {
		if err := database.Close(); err != nil {
			logger.Error("close SQLite storage", "error", err)
		}
	}()

	blockAction, allFirewallActions := buildUniversalFirewallAction(config09, factory)
	blockManager, err := blockmanager.New(policy, config09.System.BlockDuration, blockAction, database)
	if err != nil {
		return err
	}
	ruleDurations := map[string]time.Duration{}
	permanentRules := map[string]bool{}
	repeatRules := map[string]blockmanager.RepeatRule{}
	ruleActionIDs := map[string]string{}
	for ruleID, rule := range config09.Rules {
		actionDefinition := config09.Actions[rule.Action]
		ruleActionIDs[ruleID] = rule.Action
		if actionDefinition.Type == "firewall" {
			if rule.BlockDuration > 0 {
				ruleDurations[ruleID] = rule.BlockDuration
			}
			if rule.BlockPermanent {
				permanentRules[ruleID] = true
			}
			if rule.RepeatBlockMultiplier > 1 {
				repeatRules[ruleID] = blockmanager.RepeatRule{Multiplier: rule.RepeatBlockMultiplier, Maximum: rule.RepeatBlockMaxDuration}
			}
		}
	}
	blockManager.SetRuleDurations(ruleDurations, permanentRules)
	blockManager.SetRepeatRules(repeatRules)
	blockManager.SetRuleActions(ruleActionIDs)
	whitelist := universalWhitelist(config09.System.Whitelist)
	blockManager.SetWhitelist(whitelist)
	if len(allFirewallActions) > 0 {
		if _, err := blockManager.Reconcile(ctx, time.Now()); err != nil {
			return fmt.Errorf("reconcile YAML 0.9 firewall state: %w", err)
		}
		if err := blockManager.RemoveConfiguredWhitelist(ctx, nil); err != nil {
			return fmt.Errorf("remove whitelisted firewall blocks: %w", err)
		}
	} else if err := blockManager.Cleanup(ctx, time.Now()); err != nil {
		return fmt.Errorf("prune expired block records: %w", err)
	}

	legacySoftConfig := yaml09SoftBlockAdapter(config09)
	softManager, err := softblock.New(policy, database, softfeed.MaxDecisions)
	if err != nil {
		return err
	}
	if err := softManager.Configure(legacySoftConfig); err != nil {
		return fmt.Errorf("configure YAML 0.9 challenge manager: %w", err)
	}
	if err := softManager.SetConfigRevision(analysisConfigID); err != nil {
		return err
	}
	softFeedEnabled := config09HasChallenge(config09)
	if softFeedEnabled {
		if err := softManager.Restore(ctx, legacySoftConfig, time.Now(), func(ip netip.Addr, _ string) bool { return isUniversalWhitelisted(config09.System.Whitelist, ip) }); err != nil {
			return fmt.Errorf("restore YAML 0.9 challenge decisions: %w", err)
		}
	}
	softFeedPath := opts.SoftFeedSocketPath
	softFeedGroupID := -1
	var softFeedEpoch string
	if softFeedEnabled {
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

	localCtx, cancelLocal := context.WithCancel(ctx)
	localErrors := make(chan error, 3)
	localServers := 0
	defer func() {
		cancelLocal()
		for range localServers {
			<-localErrors
		}
	}()
	if len(allFirewallActions) > 0 {
		localServers++
		go func() { localErrors <- control.Serve(localCtx, opts.ControlSocketPath, blockManager) }()
	}
	if opts.WebSocketPath != "" {
		digest := sha256.Sum256(data)
		webReader, err := storage.OpenReader(config09.System.Database)
		if err != nil {
			return fmt.Errorf("open YAML web statistics reader: %w", err)
		}
		ready := make(chan struct{})
		service := &webcontrol.Service{
			Ready:     ready,
			Config:    &configservice.Service{Path: opts.Config},
			YAML:      true,
			Stats:     webReader,
			Challenge: &challengeadmin.Client{},
			Status:    webcontrol.Status{ConfigRevision: hex.EncodeToString(digest[:]), StartedAt: time.Now(), BlockMode: legacySoftConfig.BlockMode},
		}
		if len(allFirewallActions) > 0 {
			service.Reconcile = blockManager.ReconcileFirewall
			service.Unblock = blockManager.Unblock
			service.ManualBlock = blockManager.ManualBlock
			service.OnConfigSaved = func(ctx context.Context, document configservice.Document) error {
				blockManager.SetWhitelist(universalWhitelist(document.IgnoreIPs))
				return blockManager.RemoveConfiguredWhitelist(ctx, nil)
			}
		}
		if !opts.Once && envValue("LOGBAN_AUTO_APPLY", "ANTIDDOS_AUTO_APPLY") == "1" {
			service.ApplyConfig = func() { cancelCause(ErrConfigRestart) }
		}
		localServers++
		go func() {
			err := webcontrol.Serve(localCtx, opts.WebSocketPath, service)
			webReader.Close()
			localErrors <- err
		}()
		select {
		case <-ready:
		case err := <-localErrors:
			localServers--
			return fmt.Errorf("start YAML web control socket: %w", err)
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
	if len(allFirewallActions) > 0 {
		if err := waitForYAML09Socket(localCtx, opts.ControlSocketPath); err != nil {
			return fmt.Errorf("start YAML 0.9 control socket: %w", err)
		}
	}
	if softFeedEnabled {
		if err := waitForYAML09Socket(localCtx, softFeedPath); err != nil {
			return fmt.Errorf("start YAML 0.9 soft-feed socket: %w", err)
		}
	}
	cleanupCtx, cancelCleanup := context.WithCancel(ctx)
	cleanupDone := make(chan struct{})
	go func() {
		defer close(cleanupDone)
		ticker := time.NewTicker(time.Minute)
		defer ticker.Stop()
		for {
			select {
			case <-cleanupCtx.Done():
				return
			case now := <-ticker.C:
				if len(allFirewallActions) > 0 {
					if _, err := blockManager.Reconcile(cleanupCtx, now); err != nil {
						logger.Error("reconcile YAML 0.9 firewall state", "error", err)
					} else if err := blockManager.RemoveConfiguredWhitelist(cleanupCtx, nil); err != nil {
						logger.Error("remove YAML 0.9 whitelisted firewall blocks", "error", err)
					}
				} else if err := blockManager.Cleanup(cleanupCtx, now); err != nil {
					logger.Error("prune YAML 0.9 firewall history", "error", err)
				}
				if softFeedEnabled {
					if err := softManager.Cleanup(cleanupCtx, now); err != nil {
						logger.Error("prune YAML 0.9 challenge decisions", "error", err)
					}
				}
			}
		}
	}()
	defer func() {
		cancelCleanup()
		<-cleanupDone
	}()

	followers := make([]interface {
		Run(context.Context, chan<- reader.Line) error
		Close()
	}, 0, len(config09.Sources))
	sourcePaths := map[string]string{}
	sourceIDs := make([]string, 0, len(config09.Sources))
	for sourceID := range config09.Sources {
		sourceIDs = append(sourceIDs, sourceID)
	}
	sort.Strings(sourceIDs)
	for _, sourceID := range sourceIDs {
		source := config09.Sources[sourceID]
		startPosition := reader.StartPosition(source.StartPosition)
		if opts.FromStart {
			startPosition = reader.StartAtBeginning
		}
		var follower interface {
			Run(context.Context, chan<- reader.Line) error
			Close()
		}
		if source.Type == "file" {
			sourcePaths[sourceID] = source.Path
			follower, err = reader.Open(reader.Options{Source: sourceID, Path: source.Path, StartPosition: startPosition, Once: opts.Once}, logger)
		} else if source.Type == "journald" {
			sourcePaths[sourceID] = "journald"
			cursorPath := config09.System.Database + ".journal-" + sourceID + ".cursor"
			follower = reader.NewJournalUniversal(sourceID, cursorPath, logger, opts.Once)
		} else {
			sourcePaths[sourceID] = "pipe"
			follower, err = reader.NewPipe(sourceID, source.Command)
		}
		if err != nil {
			for _, opened := range followers {
				opened.Close()
			}
			return fmt.Errorf("open YAML 0.9 source %q: %w", sourceID, err)
		}
		followers = append(followers, follower)
	}
	if len(followers) == 0 {
		return fmt.Errorf("YAML 0.9 run has no sources to follow")
	}
	readerCtx, cancelReader := context.WithCancel(ctx)
	defer cancelReader()
	lines := make(chan reader.Line, lineBufferSize*len(followers))
	readerDone := make(chan error, len(followers))
	for _, follower := range followers {
		go func(follower interface {
			Run(context.Context, chan<- reader.Line) error
			Close()
		}) {
			readerDone <- follower.Run(readerCtx, lines)
		}(follower)
	}
	if socket := os.Getenv("NOTIFY_SOCKET"); socket != "" {
		conn, err := net.DialUnix("unixgram", nil, &net.UnixAddr{Name: socket, Net: "unixgram"})
		if err != nil {
			return fmt.Errorf("connect to systemd notification socket: %w", err)
		}
		_, err = conn.Write([]byte("READY=1"))
		_ = conn.Close()
		if err != nil {
			return fmt.Errorf("notify systemd of YAML 0.9 readiness: %w", err)
		}
	}
	readerRemaining := len(followers)
	statistics := runStatistics{}
	metricCollector := metrics.NewCollector()
	metricsTicker := time.NewTicker(metrics.SampleInterval)
	defer metricsTicker.Stop()
	var expiryTicker *time.Ticker
	var expiryTick <-chan time.Time
	if !opts.FromStart && !opts.Once {
		expiryTicker = time.NewTicker(time.Second)
		expiryTick = expiryTicker.C
		defer expiryTicker.Stop()
		universalEngine.AdvanceWallClock(time.Now())
	}
	defer func() {
		if err := metricCollector.Flush(context.Background(), database); err != nil {
			if runErr == nil {
				runErr = fmt.Errorf("persist final YAML 0.9 traffic statistics: %w", err)
			} else {
				logger.Error("persist final YAML 0.9 traffic statistics", "error", err)
			}
		}
	}()
	logger.Info("YAML 0.9 service started", "database_file", config09.System.Database, "sources", sourcePaths, "rules", len(config09.Rules), "analysis_config_id", analysisConfigID)
	var processingError error
	var sourceError error
	for readerRemaining > 0 || len(lines) > 0 {
		select {
		case line := <-lines:
			statistics.linesRead++
			if opts.PrintLines {
				fmt.Fprintln(os.Stdout, line.Text)
			}
			compiled := definitions[line.Source]
			parseContext := parser.YAML09ParseContext{Location: time.Local, Year: time.Now().Year()}
			var parsed parser.YAML09RecordParse
			if line.Journal != nil {
				parsed = compiled.ParseJournalRecords(parser.JournalRecord{
					Timestamp: line.Journal.Timestamp, Cursor: line.Journal.Cursor, UID: line.Journal.UID,
					Unit: line.Journal.Unit, Command: line.Journal.Command, Message: line.Journal.Message,
				}, parseContext)
			} else {
				parsed = compiled.ParseRecords(line.Text, parseContext)
			}
			if !parsed.Matched {
				acknowledgeJournalLine(ctx, line)
				continue
			}
			if len(parsed.Errors) > 0 {
				statistics.parseFailures += uint64(len(parsed.Errors))
				if opts.PrintEvents {
					for _, parseErr := range parsed.Errors {
						logger.Warn("YAML 0.9 event parse failed", "source", line.Source, "error", parseErr)
					}
				}
			}
			if len(parsed.Events) == 0 {
				acknowledgeJournalLine(ctx, line)
				continue
			}
			sort.Slice(parsed.Events, func(i, j int) bool {
				if parsed.Events[i].Timestamp.Equal(parsed.Events[j].Timestamp) {
					return parsed.Events[i].ParserID < parsed.Events[j].ParserID
				}
				return parsed.Events[i].Timestamp.Before(parsed.Events[j].Timestamp)
			})
			statistics.parsedRequests += uint64(len(parsed.Events))
			lineMatched := false
			for _, universalEvent := range parsed.Events {
				if opts.PrintEvents {
					logUniversalEvent(logger, universalEvent)
				}
				evaluations, matched, processErr := universalEngine.Process(universalEvent)
				lineMatched = lineMatched || matched
				if matched {
					statistics.matchingRequests++
				}
				if processErr != nil {
					statistics.lateEvents++
					logger.Warn("YAML 0.9 late event excluded from rule windows", "source", line.Source, "timestamp", universalEvent.Timestamp, "error", processErr)
					continue
				}
				statistics.engineProcessedRequests++
				if matched {
					statistics.evaluatedMatchingRequests++
				}
				eventViolated := false
				for _, evaluation := range evaluations {
					if evaluation.Violated {
						statistics.violatingEvaluations++
						eventViolated = true
					}
					detection := evaluation.Detection
					if detection == nil {
						continue
					}
					detectionID, err := database.RecordUniversalDetectionID(ctx, *detection, universalEvent)
					if err != nil {
						processingError = fmt.Errorf("persist YAML 0.9 detection: %w", err)
						break
					}
					statistics.emittedDetections++
					statistics.thresholdDetections++
					logUniversalDetection(logger, analysisConfigID, *detection)
					switch detection.ActionType {
					case "void":
						inserted, err := database.RecordVoidDedupe(ctx, detection.GroupIP, detection.RuleID, time.Now(), detection.DedupeFor, detectionID)
						if err != nil {
							logger.Error("persist YAML 0.9 void dedupe", "rule", detection.RuleID, "error", err)
						} else if inserted {
							logger.Info("YAML 0.9 void action recorded", "rule", detection.RuleID, "ip", detection.GroupIP, "dedupe_for", detection.DedupeFor)
						} else {
							logger.Info("YAML 0.9 void action suppressed", "rule", detection.RuleID, "ip", detection.GroupIP, "dedupe_for", detection.DedupeFor)
						}
					case "challenge":
						outcome, err := softManager.ProcessUniversal(ctx, *detection, time.Now())
						logger.Info("YAML 0.9 challenge decision", "outcome", outcome, "source", detection.SourceID, "rule", detection.RuleID, "ip", detection.GroupIP)
						if err != nil {
							logger.Error("persist YAML 0.9 challenge decision", "rule", detection.RuleID, "error", err)
						}
					case "firewall":
						result, err := blockManager.ProcessUniversalDetection(ctx, *detection, time.Now(), detectionID)
						logBlockResult(logger, result, false)
						if err != nil {
							logger.Error("persist YAML 0.9 firewall action", "ip", result.IP, "error", err)
						}
					default:
						processingError = fmt.Errorf("unsupported YAML 0.9 action type %q", detection.ActionType)
						break
					}
				}
				if eventViolated {
					statistics.violatingRequests++
				}
				if processingError != nil {
					break
				}
			}
			if metricsErr := metricCollector.AddUniversalLine(parsed.Events, lineMatched); metricsErr != nil {
				processingError = fmt.Errorf("record YAML 0.9 line metrics: %w", metricsErr)
			}
			if processingError != nil {
				break
			}
			acknowledgeJournalLine(ctx, line)
		case err := <-readerDone:
			readerRemaining--
			if err != nil && sourceError == nil {
				sourceError = err
				cancelReader()
			}
		case now := <-expiryTick:
			universalEngine.AdvanceWallClock(now)
		case <-metricsTicker.C:
			if err := metricCollector.Flush(context.Background(), database); err != nil {
				processingError = fmt.Errorf("persist YAML 0.9 traffic statistics: %w", err)
			}
		case serverErr := <-localErrors:
			localServers--
			if serverErr != nil {
				processingError = fmt.Errorf("YAML 0.9 local socket: %w", serverErr)
			}
		case <-ctx.Done():
			cancelReader()
			readerRemaining = 0
		}
		if processingError != nil {
			break
		}
	}
	if processingError != nil {
		cancelReader()
		return processingError
	}
	if err := metricCollector.Flush(context.Background(), database); err != nil {
		return fmt.Errorf("persist YAML 0.9 traffic statistics: %w", err)
	}
	if sourceError != nil {
		return sourceError
	}
	logger.Info("YAML 0.9 service stopped", "lines_read", statistics.linesRead, "parsed_events", statistics.parsedRequests, "parse_failures", statistics.parseFailures, "matching_events", statistics.matchingRequests, "detections", statistics.emittedDetections, "late_events", statistics.lateEvents)
	return nil
}

func acknowledgeJournalLine(ctx context.Context, line reader.Line) {
	if line.JournalAck == nil {
		return
	}
	select {
	case line.JournalAck <- struct{}{}:
	case <-ctx.Done():
	}
}

func factoryValid(factory universalBackendFactory) bool {
	return factory.nftables != nil && factory.iptables != nil
}

func config09HasFirewall(cfg config.YAML09Config) bool {
	for _, rule := range cfg.Rules {
		if cfg.Actions[rule.Action].Type == "firewall" {
			return true
		}
	}
	return false
}

func config09HasChallenge(cfg config.YAML09Config) bool {
	for _, rule := range cfg.Rules {
		if cfg.Actions[rule.Action].Type == "challenge" {
			return true
		}
	}
	return false
}

func buildUniversalFirewallAction(cfg config.YAML09Config, factory universalBackendFactory) (action.Action, []action.Action) {
	byRule := make(map[string]action.Action)
	byBackend := map[string]action.Action{}
	backendByRule := make(map[string]string)
	all := []action.Action{}
	ruleIDs := make([]string, 0, len(cfg.Rules))
	for ruleID := range cfg.Rules {
		ruleIDs = append(ruleIDs, ruleID)
	}
	sort.Strings(ruleIDs)
	for _, ruleID := range ruleIDs {
		rule := cfg.Rules[ruleID]
		configured := cfg.Actions[rule.Action]
		if configured.Type != "firewall" {
			continue
		}
		backend := byBackend[configured.Backend]
		if backend == nil {
			if configured.Backend == "nftables" {
				backend = factory.nftables(append([]uint16(nil), cfg.System.BlockTCPPorts...))
			} else if configured.Backend == "iptables" {
				backend = factory.iptables(append([]uint16(nil), cfg.System.BlockTCPPorts...))
			}
			byBackend[configured.Backend] = backend
			all = append(all, backend)
		}
		byRule[ruleID] = backend
		backendByRule[ruleID] = configured.Backend
	}
	if len(all) == 0 {
		return action.DryRun{}, all
	}
	// Control and other manual operations use the legacy rule ID "manual".
	// Keep its backend selection deterministic and aligned with legacy mode:
	// prefer nftables whenever any nftables action is configured.
	if backend := byBackend["nftables"]; backend != nil {
		byRule["manual"] = backend
		backendByRule["manual"] = "nftables"
	} else if backend := byBackend["iptables"]; backend != nil {
		byRule["manual"] = backend
		backendByRule["manual"] = "iptables"
	}
	return action.Router{ByRule: byRule, All: all, ByBackend: byBackend, BackendByRule: backendByRule}, all
}

func yaml09SoftBlockAdapter(cfg config.YAML09Config) config.Config {
	softBlockConfig := config.SoftBlockConfig{}
	if cfg.SoftBlock != nil {
		softBlockConfig.CookieTTL = cfg.SoftBlock.CookieTTL
	}
	legacy := config.Config{
		DatabasePath: cfg.System.Database, BlockMode: config.BlockModeHybrid,
		BlockDuration: cfg.System.BlockDuration, BlockTCPPorts: append([]uint16(nil), cfg.System.BlockTCPPorts...),
		SoftBlock: softBlockConfig,
		Engine:    config.EngineConfig{Rules: make([]config.RuleConfig, 0, len(cfg.Rules))},
	}
	if cfg.SoftBlock != nil {
		siteIDs := make([]string, 0, len(cfg.SoftBlock.Sites))
		for siteID := range cfg.SoftBlock.Sites {
			siteIDs = append(siteIDs, siteID)
		}
		sort.Strings(siteIDs)
		for _, siteID := range siteIDs {
			site := cfg.SoftBlock.Sites[siteID]
			legacy.SoftBlock.Sites = append(legacy.SoftBlock.Sites, config.SiteConfig{ID: siteID, Hosts: append([]string(nil), site.Hosts...), LogSources: append([]string(nil), site.LogSources...)})
		}
	}
	ruleIDs := make([]string, 0, len(cfg.Rules))
	for ruleID := range cfg.Rules {
		ruleIDs = append(ruleIDs, ruleID)
	}
	sort.Strings(ruleIDs)
	for _, ruleID := range ruleIDs {
		rule := cfg.Rules[ruleID]
		parts := strings.SplitN(rule.Event, ".", 2)
		if len(parts) != 2 {
			continue
		}
		actionName := config.RuleActionDryRun
		switch cfg.Actions[rule.Action].Type {
		case "challenge":
			actionName = config.RuleActionSoftBlock
		case "firewall":
			if cfg.Actions[rule.Action].Backend == "nftables" {
				actionName = config.RuleActionNFTables
			} else {
				actionName = config.RuleActionIPTables
			}
		}
		legacy.Engine.Rules = append(legacy.Engine.Rules, config.RuleConfig{ID: ruleID, LogSource: parts[0], Action: actionName})
	}
	return legacy
}

func universalWhitelist(values []string) func(netip.Addr, string) bool {
	return func(ip netip.Addr, _ string) bool { return isUniversalWhitelisted(values, ip) }
}

func isUniversalWhitelisted(values []string, ip netip.Addr) bool {
	ip = ip.Unmap()
	for _, value := range values {
		if prefix, err := netip.ParsePrefix(value); err == nil && prefix.Contains(ip) {
			return true
		}
		if address, err := netip.ParseAddr(value); err == nil && address.Unmap() == ip {
			return true
		}
	}
	return false
}

func waitForYAML09Socket(ctx context.Context, path string) error {
	deadline := time.NewTimer(3 * time.Second)
	defer deadline.Stop()
	ticker := time.NewTicker(5 * time.Millisecond)
	defer ticker.Stop()
	for {
		info, err := os.Stat(path)
		if err == nil {
			if info.Mode()&os.ModeSocket == 0 {
				return fmt.Errorf("%q is not a Unix socket", path)
			}
			return nil
		}
		if !errors.Is(err, os.ErrNotExist) {
			return err
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-deadline.C:
			return fmt.Errorf("timed out waiting for %q", path)
		case <-ticker.C:
		}
	}
}

func logUniversalEvent(logger *slog.Logger, event request.UniversalEvent) {
	logger.Info("YAML 0.9 event parsed", "timestamp", event.Timestamp, "source", event.SourceID, "parser", event.ParserID, "ip", event.IP, "fields", event.Fields, "raw", event.Raw)
}

func logUniversalDetection(logger *slog.Logger, analysisConfigID string, detection engine.UniversalDetection) {
	logger.Warn("YAML 0.9 event pattern detected", "rule", detection.RuleID, "rule_revision", detection.RuleRevision, "analysis_config_id", analysisConfigID, "source", detection.SourceID, "parser", detection.ParserID, "group_ip", detection.GroupIP, "event_timestamp", detection.EventTimestamp, "count", detection.Count, "window", detection.Window, "threshold", detection.Threshold, "action", detection.Action, "action_type", detection.ActionType, "action_backend", detection.ActionBackend)
}
