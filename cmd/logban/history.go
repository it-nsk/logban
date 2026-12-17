package main

import (
	"bytes"
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/it-nsk/logban/internal/action"
	"github.com/it-nsk/logban/internal/config"
	"github.com/it-nsk/logban/internal/engine"
	"github.com/it-nsk/logban/internal/history"
	"github.com/it-nsk/logban/internal/parser"
	"github.com/it-nsk/logban/internal/storage"
)

const historyUsage = `Usage:
  logban history run [--source ID] --directory DIR --name-regex RE [OPTIONS]
  logban history preview --directory DIR --name-regex RE [OPTIONS]
  logban history import --config FILE --source ID --directory DIR \
      --name-regex RE --output FILE [OPTIONS]
  logban history report --database FILE
  logban history detections --database FILE [--limit N] [--before ID] [--from RFC3339 --to RFC3339]
  logban history publish --config FILE --database FILE --confirm-import ID
  logban history rewrite-rule --config FILE --database FILE --confirm-import ID --rule ID --from RFC3339 --to RFC3339
  logban history rewrite-plan --config FILE --source-file SOURCE=ABS_PATH [--source-file SOURCE=ABS_PATH...]
  logban history rewrite-apply --config FILE --source-file SOURCE=ABS_PATH... --plan FILE --confirm-plan ID
  logban history preflight --database FILE --database FILE [--database FILE...]
  logban history catalog list --catalog FILE
  logban history catalog coverage --catalog FILE --source ID --from RFC3339 --to RFC3339
  logban history catalog traffic --catalog FILE --from RFC3339 --to RFC3339
  logban history catalog detections --catalog FILE --from RFC3339 --to RFC3339 [--limit N]
  logban history catalog --catalog FILE --database FILE [--replace-import ID]

The RE2 regular expression is matched against each base filename in DIR, not
against the full path. Matching is not implicitly anchored; use ^ and $ when a
whole-name match is required. Preview is read-only and never opens the live
database or invokes blocking actions.

Run snapshots the source parser and enabled rules from the normal config,
analyzes all matching archives in event-time order, and atomically appends the
backdated traffic and dry-run detections to the configured database. By default
eligible IP detections are kept as historical observation records; no firewall
or soft-block action is invoked unless both --apply-blocks and
--confirm-archive-blocks are set.

With --snapshot-current, the selected source's active log is read through one
open file descriptor up to its size at command start. Appends after that point
are excluded and no duplicate snapshot file is created.
`

var historicalFirewallActions = func(cfg config.LegacyConfig) (action.Action, action.Action) {
	return &action.NFTables{BlockTCPPorts: cfg.BlockTCPPorts}, &action.IPTables{BlockTCPPorts: cfg.BlockTCPPorts}
}

func historyCommand(ctx context.Context, args []string, out io.Writer) error {
	if len(args) == 0 || args[0] == "-h" || args[0] == "--help" {
		_, err := io.WriteString(out, historyUsage)
		return err
	}
	if args[0] == "import" {
		return historyImportCommand(ctx, args[1:], out)
	}
	if args[0] == "run" {
		return historyRunCommand(ctx, args[1:], out)
	}
	if args[0] == "report" {
		return historyReportCommand(ctx, args[1:], out)
	}
	if args[0] == "detections" {
		return historyDetectionsCommand(ctx, args[1:], out)
	}
	if args[0] == "publish" {
		return historyPublishCommand(ctx, args[1:], out)
	}
	if args[0] == "rewrite-rule" {
		return historyRewriteRuleCommand(ctx, args[1:], out)
	}
	if args[0] == "rewrite-plan" {
		return historyRewritePlanCommand(ctx, args[1:], out)
	}
	if args[0] == "rewrite-apply" {
		return historyRewriteApplyCommand(ctx, args[1:], out)
	}
	if args[0] == "preflight" {
		return historyPreflightCommand(ctx, args[1:], out)
	}
	if args[0] == "catalog" {
		return historyCatalogCommand(ctx, args[1:], out)
	}
	if args[0] != "preview" {
		return fmt.Errorf("unknown history command %q; use logban history --help", args[0])
	}
	return historyPreviewCommand(ctx, args[1:], out)
}

func historyRunCommand(ctx context.Context, args []string, out io.Writer) error {
	var configFile, sourceID, directory, nameRegex, resultPath, order, timezone, workDirectory, fromText, toText string
	var syslogYear, maxFiles, maxLineBytes int
	var applyBlocks, confirmArchiveBlocks, snapshotCurrent bool
	var maxInputBytes, maxExpandedBytes, sortMemoryBytes, maxSortBytes, allowMalformed int64
	f := flag.NewFlagSet("history run", flag.ContinueOnError)
	f.SetOutput(out)
	f.StringVar(&configFile, "config", configPath(), "normal LogBan configuration")
	f.StringVar(&sourceID, "source", "", "configured logical log source (optional when only one exists)")
	f.StringVar(&directory, "directory", "", "absolute directory containing archived logs (defaults beside current log with --snapshot-current)")
	f.StringVar(&nameRegex, "name-regex", "", "Go RE2 expression matched against base filenames (defaults to numeric rotations with --snapshot-current)")
	f.StringVar(&resultPath, "result", "", "retain the isolated result at this new absolute path")
	f.StringVar(&workDirectory, "work-directory", "", "existing durable directory for sort files (defaults beside the configured database)")
	f.StringVar(&order, "order", history.OrderNatural, "discovery order: natural, lexical, or first-event")
	f.StringVar(&timezone, "timezone", "", "IANA timezone for records without an offset")
	f.IntVar(&syslogYear, "syslog-year", 0, "explicit year for legacy syslog records")
	f.IntVar(&maxFiles, "max-files", 1000, "maximum matched files")
	f.Int64Var(&maxInputBytes, "max-input-bytes", 100<<30, "maximum total compressed/input bytes")
	f.Int64Var(&maxExpandedBytes, "max-expanded-bytes", 200<<30, "maximum total expanded bytes")
	f.IntVar(&maxLineBytes, "max-line-bytes", 1<<20, "maximum bytes in one log line")
	f.Int64Var(&sortMemoryBytes, "sort-memory-bytes", 256<<20, "approximate in-memory external-sort chunk size")
	f.Int64Var(&maxSortBytes, "max-sort-bytes", 50<<30, "maximum temporary external-sort disk usage")
	f.Int64Var(&allowMalformed, "allow-malformed", 0, "explicit maximum malformed lines which may be skipped")
	f.StringVar(&fromText, "from", "", "optional period start, inclusive (RFC3339; requires --to)")
	f.StringVar(&toText, "to", "", "optional period end, exclusive (RFC3339; requires --from)")
	f.BoolVar(&applyBlocks, "apply-blocks", false, "apply firewall blocks from historical detections (requires --confirm-archive-blocks)")
	f.BoolVar(&confirmArchiveBlocks, "confirm-archive-blocks", false, "confirm that historical detections must block from now")
	f.BoolVar(&snapshotCurrent, "snapshot-current", false, "include a bounded read of the selected source's active log at its size when the command starts")
	if err := f.Parse(args); err != nil {
		return err
	}
	if f.NArg() != 0 {
		return fmt.Errorf("unexpected arguments: %v", f.Args())
	}
	yamlConfig, loadErr := loadHistoryRunYAML09(configFile)
	if loadErr != nil {
		return loadErr
	}
	if yamlConfig != nil {
		if applyBlocks || confirmArchiveBlocks {
			return fmt.Errorf("YAML 0.9 history run does not support --apply-blocks or --confirm-archive-blocks yet")
		}
		if snapshotCurrent {
			return fmt.Errorf("YAML 0.9 history run does not support --snapshot-current yet")
		}
		from, to, err := parseHistoryPeriod(fromText, toText)
		if err != nil {
			return err
		}
		return historyRunUniversal(ctx, *yamlConfig, sourceID, directory, nameRegex, resultPath, workDirectory, order, timezone, syslogYear, maxFiles, maxLineBytes, maxInputBytes, maxExpandedBytes, sortMemoryBytes, maxSortBytes, allowMalformed, from, to, out)
	}
	if applyBlocks != confirmArchiveBlocks {
		return fmt.Errorf("historical enforcement requires both --apply-blocks and --confirm-archive-blocks")
	}
	from, to, err := parseHistoryPeriod(fromText, toText)
	if err != nil {
		return err
	}
	cfg, err := config.LoadLegacy(configFile)
	if err != nil {
		return err
	}
	if sourceID == "" {
		if snapshotCurrent && len(cfg.LogSources) > 1 {
			if resultPath != "" {
				return fmt.Errorf("--result requires an explicit --source when analyzing multiple sources")
			}
			for _, source := range cfg.LogSources {
				if source.Format == config.LogFormatJournal {
					continue
				}
				sourceArgs := append(append([]string(nil), args...), "--source", source.ID)
				if err := historyRunCommand(ctx, sourceArgs, out); err != nil {
					if strings.Contains(err.Error(), "no supported events were parsed") {
						fmt.Fprintf(out, "Skipped source %s: no supported events in its current log/rotations.\n", source.ID)
						continue
					}
					return err
				}
			}
			return nil
		}
		if len(cfg.LogSources) != 1 {
			return fmt.Errorf("--source is required when the config has %d log sources", len(cfg.LogSources))
		}
		sourceID = cfg.LogSources[0].ID
	}
	currentSnapshotPath := ""
	if snapshotCurrent {
		var selectedSource *config.LogSourceConfig
		for index := range cfg.LogSources {
			if cfg.LogSources[index].ID == sourceID {
				selectedSource = &cfg.LogSources[index]
				break
			}
		}
		if selectedSource == nil {
			return fmt.Errorf("unknown configured source %q", sourceID)
		}
		currentSnapshotPath = selectedSource.Path
		if currentSnapshotPath == "" {
			return fmt.Errorf("source %q has no active path to snapshot", sourceID)
		}
		if directory == "" {
			directory = filepath.Dir(currentSnapshotPath)
		}
		if nameRegex == "" {
			nameRegex = "^" + regexp.QuoteMeta(filepath.Base(currentSnapshotPath)) + `\.[0-9]+(\.gz)?$`
		}
		if (selectedSource.Format == config.LogFormatSyslogSSHD || selectedSource.Format == config.LogFormatNetfilterLog) && timezone == "" {
			timezone = time.Local.String()
			if syslogYear == 0 {
				syslogYear = time.Now().Year()
			}
			fmt.Fprintf(out, "Current-log defaults: timezone=%s syslog-year=%d.\n", timezone, syslogYear)
		}
	}
	if workDirectory == "" {
		workDirectory = filepath.Dir(cfg.DatabasePath)
	}
	if !filepath.IsAbs(workDirectory) {
		return fmt.Errorf("work directory must be absolute")
	}
	keepResult := resultPath != ""
	if resultPath == "" {
		resultPath, err = reserveHistoryResultPath(workDirectory)
		if err != nil {
			return err
		}
	}
	var location *time.Location
	if timezone != "" {
		location, err = time.LoadLocation(timezone)
		if err != nil {
			return fmt.Errorf("load timezone %q: %w", timezone, err)
		}
	}
	ruleIDs := make([]string, 0)
	for _, rule := range cfg.Engine.Rules {
		if rule.LogSource == sourceID && !rule.ExplicitlyDisabled {
			ruleIDs = append(ruleIDs, rule.ID)
		}
	}
	sort.Strings(ruleIDs)
	fmt.Fprintf(out, "Historical analysis: source=%s files=%s/%s rules=%s target=%s\n", sourceID, directory, nameRegex, strings.Join(ruleIDs, ","), cfg.DatabasePath)
	if applyBlocks {
		fmt.Fprintln(out, "Historical enforcement is enabled: eligible historical detections will create firewall blocks from now.")
	} else {
		fmt.Fprintln(out, "Enforcement is disabled: no real blocks, soft-block decisions, or notifications will be created; eligible IP detections will be recorded as observations.")
	}
	if snapshotCurrent {
		fmt.Fprintf(out, "Current log snapshot enabled: %s (streamed to its starting byte boundary; no copy is created).\n", currentSnapshotPath)
	}
	result, err := history.Import(ctx, history.ImportOptions{
		Config: cfg, SourceID: sourceID, Directory: directory, NameRegex: nameRegex, OutputPath: resultPath,
		Order: order, Location: location, SyslogYear: syslogYear, MaxFiles: maxFiles,
		MaxInputBytes: maxInputBytes, MaxExpandedBytes: maxExpandedBytes, MaxLineBytes: maxLineBytes,
		SortMemoryBytes: sortMemoryBytes, MaxSortBytes: maxSortBytes, TempDirectory: workDirectory, AllowMalformed: allowMalformed,
		From: from, To: to,
		CurrentSnapshotPath: currentSnapshotPath,
		Progress: func(progress history.ImportProgress) {
			if progress.Stage == "read-sort" {
				fmt.Fprintf(out, "Read/sorted files: %d; lines: %d; parsed: %d\n", progress.Files, progress.Lines, progress.Parsed)
			} else {
				fmt.Fprintf(out, "Analyzed: %d/%d events; detections: %d\n", progress.Processed, progress.Parsed, progress.Detections)
			}
		},
	})
	if err != nil {
		return err
	}
	published, err := history.PublishToDatabase(ctx, result.OutputPath, cfg.DatabasePath, result.ImportID)
	if err != nil {
		if applyBlocks && strings.Contains(err.Error(), "overlaps existing source traffic") {
			count, blockErr := applyHistoricalBlocks(ctx, cfg, result.ImportID, result.OutputPath)
			if blockErr != nil {
				return blockErr
			}
			fmt.Fprintf(out, "Historical traffic/detections were not republished because they overlap existing history; %d new firewall blocks were applied from the isolated result.\n", count)
			return nil
		}
		fmt.Fprintf(out, "Isolated result retained for review/retry: %s (import %s)\n", result.OutputPath, result.ImportID)
		return fmt.Errorf("publish historical analysis: %w", err)
	}
	if applyBlocks {
		count, err := applyHistoricalBlocks(ctx, cfg, result.ImportID, "")
		if err != nil {
			return err
		}
		fmt.Fprintf(out, "Historical enforcement applied: %d new firewall blocks; each uses its remaining event-time duration.\n", count)
	} else {
		count, err := recordHistoricalObservations(ctx, cfg, result.ImportID)
		if err != nil {
			return err
		}
		fmt.Fprintf(out, "Historical observations recorded: %d eligible IP detections; firewall unchanged.\n", count)
	}
	if !keepResult {
		removeHistoryResultFiles(result.OutputPath)
	}
	if published.AlreadyPublished {
		fmt.Fprintf(out, "Historical analysis was already recorded: import=%s source=%s period=[%s, %s); no rows were duplicated.\n",
			result.ImportID, sourceID, formatHistoryTime(published.Entry.From), formatHistoryTime(published.Entry.To))
	} else {
		fmt.Fprintf(out, "Historical analysis recorded: import=%s source=%s events=%d detections=%d period=[%s, %s) warm-up-complete=%t\n",
			result.ImportID, sourceID, result.Published, published.Detections, formatHistoryTime(published.Entry.From), formatHistoryTime(published.Entry.To), result.WarmupComplete)
	}
	if !result.WarmupComplete {
		fmt.Fprintln(out, "Warning: no earlier archive events were available to warm the first rule window; detections near the beginning may be undercounted.")
	}
	if keepResult {
		fmt.Fprintf(out, "Isolated result retained: %s\n", result.OutputPath)
	}
	return nil
}

func loadHistoryRunYAML09(path string) (*config.Config, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		// Preserve the legacy loader's error and precedence for JSON configs.
		return nil, nil
	}
	trimmed := bytes.TrimSpace(data)
	if len(trimmed) == 0 {
		return nil, nil
	}
	if trimmed[0] == '{' {
		if !json.Valid(trimmed) {
			return nil, nil
		}
		var topLevel map[string]json.RawMessage
		if err := json.Unmarshal(trimmed, &topLevel); err != nil {
			return nil, nil
		}
		if _, ok := topLevel["system"]; !ok {
			return nil, nil
		}
	}
	cfg, err := config.Decode(bytes.NewReader(data))
	if err != nil {
		return nil, fmt.Errorf("load YAML 0.9 configuration %q: %w", path, err)
	}
	return &cfg, nil
}

func reserveHistoryResultPath(directory string) (string, error) {
	file, err := os.CreateTemp(directory, ".logban-history-result-*.sqlite")
	if err != nil {
		return "", fmt.Errorf("reserve history result path: %w", err)
	}
	path := file.Name()
	if err := file.Close(); err != nil {
		return "", err
	}
	if err := os.Remove(path); err != nil {
		return "", fmt.Errorf("prepare history result path: %w", err)
	}
	return path, nil
}

func historyRunUniversal(
	ctx context.Context,
	cfg config.Config,
	sourceID, directory, nameRegex, resultPath, workDirectory, order, timezone string,
	syslogYear, maxFiles, maxLineBytes int,
	maxInputBytes, maxExpandedBytes, sortMemoryBytes, maxSortBytes, allowMalformed int64,
	from, to time.Time,
	out io.Writer,
) error {
	if sourceID == "" {
		if len(cfg.Sources) != 1 {
			return fmt.Errorf("--source is required when the YAML config has %d log sources", len(cfg.Sources))
		}
		for id := range cfg.Sources {
			sourceID = id
		}
	}
	if _, ok := cfg.Sources[sourceID]; !ok {
		return fmt.Errorf("unknown configured source %q", sourceID)
	}
	if workDirectory == "" {
		workDirectory = filepath.Dir(cfg.System.Database)
	}
	if !filepath.IsAbs(workDirectory) {
		return fmt.Errorf("work directory must be absolute")
	}
	keepResult := resultPath != ""
	var err error
	if resultPath == "" {
		resultPath, err = reserveHistoryResultPath(workDirectory)
		if err != nil {
			return err
		}
	}
	var location *time.Location
	if timezone != "" {
		location, err = time.LoadLocation(timezone)
		if err != nil {
			return fmt.Errorf("load timezone %q: %w", timezone, err)
		}
	}
	ruleIDs := make([]string, 0)
	for ruleID, rule := range cfg.Rules {
		if strings.HasPrefix(rule.Event, sourceID+".") {
			ruleIDs = append(ruleIDs, ruleID)
		}
	}
	sort.Strings(ruleIDs)
	fmt.Fprintf(out, "Historical analysis: source=%s files=%s/%s rules=%s target=%s\n", sourceID, directory, nameRegex, strings.Join(ruleIDs, ","), cfg.System.Database)
	fmt.Fprintln(out, "Enforcement is disabled: no real blocks, soft-block decisions, or notifications will be created.")
	options := history.ImportOptions{
		SourceID: sourceID, Directory: directory, NameRegex: nameRegex, OutputPath: resultPath,
		Order: order, Location: location, SyslogYear: syslogYear, MaxFiles: maxFiles,
		MaxInputBytes: maxInputBytes, MaxExpandedBytes: maxExpandedBytes, MaxLineBytes: maxLineBytes,
		SortMemoryBytes: sortMemoryBytes, MaxSortBytes: maxSortBytes, TempDirectory: workDirectory,
		AllowMalformed: allowMalformed, From: from, To: to,
		Progress: func(progress history.ImportProgress) {
			if progress.Stage == "read-sort" {
				fmt.Fprintf(out, "Read/sorted files: %d; lines: %d; parsed: %d\n", progress.Files, progress.Lines, progress.Parsed)
			} else {
				fmt.Fprintf(out, "Analyzed: %d/%d events; detections: %d\n", progress.Processed, progress.Parsed, progress.Detections)
			}
		},
	}
	result, err := history.ImportUniversal(ctx, history.UniversalImportOptions{ImportOptions: options, YAMLConfig: cfg})
	if err != nil {
		return err
	}
	published, err := history.PublishToDatabase(ctx, result.OutputPath, cfg.System.Database, result.ImportID)
	if err != nil {
		fmt.Fprintf(out, "Isolated result retained for review/retry: %s (import %s)\n", result.OutputPath, result.ImportID)
		return fmt.Errorf("publish historical analysis: %w", err)
	}
	if !keepResult {
		removeHistoryResultFiles(result.OutputPath)
	}
	fmt.Fprintf(out, "Archive input: files: %d; lines: %d; parsed: %d; ignored: %d; malformed: %d; warm-up events: %d\n",
		result.Files, result.Lines, result.Parsed, result.Ignored, result.Malformed, result.Warmup)
	if published.AlreadyPublished {
		fmt.Fprintf(out, "Historical analysis was already recorded: import=%s source=%s period=[%s, %s); no rows were duplicated.\n",
			result.ImportID, sourceID, formatHistoryTime(published.Entry.From), formatHistoryTime(published.Entry.To))
	} else {
		fmt.Fprintf(out, "Historical analysis recorded: import=%s source=%s events=%d detections=%d period=[%s, %s); enforcement remains disabled.\n",
			result.ImportID, sourceID, result.Published, published.Detections, formatHistoryTime(published.Entry.From), formatHistoryTime(published.Entry.To))
	}
	if !result.WarmupComplete {
		fmt.Fprintln(out, "Warning: no earlier archive events were available to warm the first rule window; detections near the beginning may be undercounted.")
	}
	if keepResult {
		fmt.Fprintf(out, "Isolated result retained: %s\n", result.OutputPath)
	}
	return nil
}

func applyHistoricalBlocks(ctx context.Context, cfg config.LegacyConfig, importID, detectionDatabase string) (int, error) {
	store, err := storage.Open(cfg.DatabasePath)
	if err != nil {
		return 0, err
	}
	defer store.Close()
	detectionStore := store
	if detectionDatabase != "" {
		detectionStore, err = storage.Open(detectionDatabase)
		if err != nil {
			return 0, err
		}
		defer detectionStore.Close()
	}
	detections, err := detectionStore.HistoricalDetectionsForImport(ctx, importID)
	if err != nil {
		return 0, fmt.Errorf("read historical detections: %w", err)
	}
	rules := make(map[string]config.RuleConfig, len(cfg.Engine.Rules))
	for _, rule := range cfg.Engine.Rules {
		rules[rule.ID] = rule
	}
	nft, ipt := historicalFirewallActions(cfg)
	now := time.Now()
	applied := 0
	for _, detection := range detections {
		rule, ok := rules[detection.RuleID]
		if !ok || rule.GroupBy != "ip" {
			continue
		}
		mode := config.EffectiveRuleAction(cfg.BlockMode, rule)
		var backend action.Action
		switch mode {
		case config.RuleActionNFTables:
			backend = nft
		case config.RuleActionIPTables:
			backend = ipt
		default:
			continue
		}
		ip, err := netip.ParseAddr(detection.TriggerIP)
		if err != nil {
			continue
		}
		ip = ip.Unmap()
		if ignoredHistoricalIP(cfg, rule, ip) {
			continue
		}
		duration := cfg.BlockDuration
		if rule.BlockDuration != 0 {
			duration = rule.BlockDuration
		}
		// Historical enforcement must not turn an old archive record into a
		// fresh ban. The original lease is anchored to the event timestamp, so
		// only its remaining duration can reach the firewall.
		expires := detection.EventTime.Add(duration)
		if rule.BlockPermanent {
			expires = time.Date(9999, time.December, 31, 23, 59, 59, 0, time.UTC)
		}
		// Both firewall backends require at least one full second of lease time.
		if !expires.After(now.Add(time.Second)) {
			continue
		}
		result := backend.Apply(ctx, action.BlockRequest{IP: ip, RuleID: rule.ID, ExpiresAt: expires})
		if result.Status == action.StatusApplied {
			if err := store.RecordBlockWithAction(ctx, ip, rule.ID, mode, now, expires); err != nil {
				return applied, err
			}
			applied++
		} else if result.Status != action.StatusAlreadyActive {
			return applied, fmt.Errorf("apply historical block %s for rule %s: %v", ip, rule.ID, result.Err)
		}
	}
	return applied, nil
}

// recordHistoricalObservations writes a provenance-keyed audit projection for
// archive detections.  Historical timestamps stay historical, and this path
// never creates a lease or invokes an action backend.
func recordHistoricalObservations(ctx context.Context, cfg config.LegacyConfig, importID string) (int, error) {
	store, err := storage.Open(cfg.DatabasePath)
	if err != nil {
		return 0, err
	}
	defer store.Close()
	detections, err := store.HistoricalDetectionsForImport(ctx, importID)
	if err != nil {
		return 0, fmt.Errorf("read historical detections for observation: %w", err)
	}
	rules := make(map[string]config.RuleConfig, len(cfg.Engine.Rules))
	for _, rule := range cfg.Engine.Rules {
		rules[rule.ID] = rule
	}
	recorded := 0
	for _, detection := range detections {
		rule, ok := rules[detection.RuleID]
		if !ok || rule.GroupBy != "ip" {
			continue
		}
		ip, err := netip.ParseAddr(detection.TriggerIP)
		if err != nil || ignoredHistoricalIP(cfg, rule, ip.Unmap()) {
			continue
		}
		duration := cfg.BlockDuration
		if rule.BlockDuration != 0 {
			duration = rule.BlockDuration
		}
		expires := detection.EventTime.Add(duration)
		if rule.BlockPermanent {
			expires = time.Date(9999, time.December, 31, 23, 59, 59, 0, time.UTC)
		}
		created, err := store.RecordHistoricalObservation(ctx, importID, detection.ID, ip.Unmap(), rule.ID, detection.EventTime, expires)
		if err != nil {
			return recorded, err
		}
		if created {
			recorded++
		}
	}
	return recorded, nil
}

func ignoredHistoricalIP(cfg config.LegacyConfig, rule config.RuleConfig, ip netip.Addr) bool {
	for _, value := range append(append([]string{}, cfg.Engine.IgnoreIPs...), rule.IgnoreIPs...) {
		if candidate, err := netip.ParseAddr(value); err == nil && candidate.Unmap() == ip {
			return true
		}
	}
	return false
}

func removeHistoryResultFiles(path string) {
	_ = os.Remove(path)
	_ = os.Remove(path + "-wal")
	_ = os.Remove(path + "-shm")
}

func historyDetectionsCommand(ctx context.Context, args []string, out io.Writer) error {
	var database, fromText, toText string
	var limit int
	var before int64
	flags := flag.NewFlagSet("history detections", flag.ContinueOnError)
	flags.SetOutput(out)
	flags.StringVar(&database, "database", "", "isolated historical SQLite result")
	flags.StringVar(&fromText, "from", "", "optional inclusive RFC3339 time")
	flags.StringVar(&toText, "to", "", "optional exclusive RFC3339 time")
	flags.IntVar(&limit, "limit", 100, "rows per page (1-1000)")
	flags.Int64Var(&before, "before", 0, "pagination cursor from prior page")
	if err := flags.Parse(args); err != nil {
		return err
	}
	if database == "" || flags.NArg() != 0 || limit < 1 || limit > 1000 || before < 0 {
		return fmt.Errorf("usage: logban history detections --database FILE [--limit 1..1000] [--before ID] [--from RFC3339 --to RFC3339]")
	}
	reader, err := storage.OpenReader(database)
	if err != nil {
		return err
	}
	defer reader.Close()
	imports, err := reader.HistoryImports(ctx)
	if err != nil {
		return err
	}
	if len(imports) != 1 {
		return fmt.Errorf("isolated result must contain exactly one import")
	}
	from, to := imports[0].FirstEvent, imports[0].LastEvent.Add(time.Nanosecond)
	if fromText != "" || toText != "" {
		if fromText == "" || toText == "" {
			return fmt.Errorf("from and to must be supplied together")
		}
		from, err = time.Parse(time.RFC3339, fromText)
		if err != nil {
			return err
		}
		to, err = time.Parse(time.RFC3339, toText)
		if err != nil {
			return err
		}
	}
	if !from.Before(to) {
		return fmt.Errorf("from must be before to")
	}
	fromUnix := from.Unix() / 15 * 15
	toUnix := (to.Unix() + 14) / 15 * 15
	if to.UnixNano()%int64(time.Second) != 0 && to.Unix()%15 == 0 {
		toUnix += 15
	}
	if toUnix <= fromUnix {
		toUnix = fromUnix + 15
	}
	dashboard, err := reader.Dashboard(ctx, time.Unix(fromUnix, 0), time.Unix(toUnix, 0), before, limit)
	if err != nil {
		return err
	}
	w := tabwriter.NewWriter(out, 0, 4, 2, ' ', 0)
	fmt.Fprintln(w, "TIME\tIP\tRULE\tCOUNT/THRESHOLD\tMETHOD\tPATH\tSTATUS\tUSER AGENT")
	for _, d := range dashboard.Detections {
		fmt.Fprintf(w, "%s\t%s\t%s\t%d/%d\t%s\t%s\t%d\t%s\n", d.EventTime, d.IP, d.Rule, d.Count, d.Threshold, d.Method, d.Path, d.Status, d.UserAgent)
	}
	fmt.Fprintf(w, "Total: %d; shown: %d; next --before: %d\n", dashboard.DetectionCount, len(dashboard.Detections), dashboard.NextBefore)
	return w.Flush()
}

func historyPublishCommand(ctx context.Context, args []string, out io.Writer) error {
	var configPath, resultPath, confirmImport string
	flags := flag.NewFlagSet("history publish", flag.ContinueOnError)
	flags.SetOutput(out)
	flags.StringVar(&configPath, "config", config.DefaultPath, "configured target database")
	flags.StringVar(&resultPath, "database", "", "completed isolated historical result SQLite path")
	flags.StringVar(&confirmImport, "confirm-import", "", "exact immutable import ID to publish")
	if err := flags.Parse(args); err != nil {
		return err
	}
	if flags.NArg() != 0 || resultPath == "" || confirmImport == "" {
		return fmt.Errorf("usage: logban history publish --config FILE --database FILE --confirm-import ID")
	}
	cfg, yamlConfig, err := loadHistoryImportConfig(configPath)
	if err != nil {
		return err
	}
	databasePath := cfg.DatabasePath
	if yamlConfig != nil {
		databasePath = yamlConfig.System.Database
	}
	result, err := history.PublishToDatabase(ctx, resultPath, databasePath, confirmImport)
	if err != nil {
		return err
	}
	if yamlConfig != nil {
		if result.AlreadyPublished {
			_, err = fmt.Fprintf(out, "Already published: import=%s; YAML action-policy records were not written.\n", result.Entry.ImportID)
			return err
		}
		_, err = fmt.Fprintf(out, "Published historical result: import=%s source=%s period=[%s, %s) traffic samples=%d detections=%d; YAML action-policy records were not written.\n", result.Entry.ImportID, result.Entry.SourceID, formatHistoryTime(result.Entry.From), formatHistoryTime(result.Entry.To), result.TrafficSamples, result.Detections)
		return err
	}
	count, observeErr := recordHistoricalObservations(ctx, cfg, result.Entry.ImportID)
	if observeErr != nil {
		return observeErr
	}
	if result.AlreadyPublished {
		_, err = fmt.Fprintf(out, "Already published: import=%s; historical observations added: %d\n", result.Entry.ImportID, count)
		return err
	}
	_, err = fmt.Fprintf(out, "Published historical result: import=%s source=%s period=[%s, %s) traffic samples=%d detections=%d; %d historical observations were recorded, with no real blocks or soft-block decisions.\n", result.Entry.ImportID, result.Entry.SourceID, formatHistoryTime(result.Entry.From), formatHistoryTime(result.Entry.To), result.TrafficSamples, result.Detections, count)
	return err
}

func historyRewriteRuleCommand(ctx context.Context, args []string, out io.Writer) error {
	var configPath, resultPath, importID, ruleID, fromText, toText string
	flags := flag.NewFlagSet("history rewrite-rule", flag.ContinueOnError)
	flags.SetOutput(out)
	flags.StringVar(&configPath, "config", config.DefaultPath, "configured target database")
	flags.StringVar(&resultPath, "database", "", "completed isolated historical result SQLite path")
	flags.StringVar(&importID, "confirm-import", "", "exact immutable import ID")
	flags.StringVar(&ruleID, "rule", "", "configured rule ID to replace")
	flags.StringVar(&fromText, "from", "", "replacement start, inclusive (RFC3339)")
	flags.StringVar(&toText, "to", "", "replacement end, exclusive (RFC3339)")
	if err := flags.Parse(args); err != nil {
		return err
	}
	if flags.NArg() != 0 || resultPath == "" || importID == "" || ruleID == "" {
		return fmt.Errorf("usage: logban history rewrite-rule --config FILE --database FILE --confirm-import ID --rule ID --from RFC3339 --to RFC3339")
	}
	from, to, err := parseHistoryPeriod(fromText, toText)
	if err != nil {
		return err
	}
	cfg, yamlConfig, err := loadHistoryImportConfig(configPath)
	if err != nil {
		return err
	}
	sourceID := ""
	if yamlConfig != nil {
		rule, exists := yamlConfig.Rules[ruleID]
		if !exists {
			return fmt.Errorf("configured rule %q not found", ruleID)
		}
		parts := strings.SplitN(rule.Event, ".", 2)
		if len(parts) != 2 || parts[0] == "" || parts[1] == "" {
			return fmt.Errorf("configured rule %q has invalid event reference %q", ruleID, rule.Event)
		}
		sourceID = parts[0]
		if _, exists := yamlConfig.Sources[sourceID]; !exists {
			return fmt.Errorf("configured rule %q references unknown source %q", ruleID, sourceID)
		}
	} else {
		for _, rule := range cfg.Engine.Rules {
			if rule.ID == ruleID {
				sourceID = rule.LogSource
				break
			}
		}
	}
	if sourceID == "" {
		return fmt.Errorf("configured rule %q not found", ruleID)
	}
	databasePath := cfg.DatabasePath
	if yamlConfig != nil {
		databasePath = yamlConfig.System.Database
	}
	store, err := storage.OpenHistoricalPublisher(databasePath)
	if err != nil {
		return err
	}
	defer store.Close()
	count, err := store.RewriteHistoricalRule(ctx, resultPath, importID, sourceID, ruleID, from, to)
	if err != nil {
		return fmt.Errorf("rewrite historical rule: %w", err)
	}
	if yamlConfig != nil {
		_, err = fmt.Fprintf(out, "Rewrote historical detections: rule=%s source=%s period=[%s, %s) detections=%d; YAML action-policy records were not written.\n", ruleID, sourceID, formatHistoryTime(from), formatHistoryTime(to), count)
		return err
	}
	if err := store.DeleteHistoricalObservations(ctx, importID, ruleID, from, to); err != nil {
		return err
	}
	observations, err := recordHistoricalObservations(ctx, cfg, importID)
	if err != nil {
		return err
	}
	_, err = fmt.Fprintf(out, "Rewrote historical detections: rule=%s source=%s period=[%s, %s) detections=%d; traffic aggregates were preserved; historical observations added=%d.\n", ruleID, sourceID, formatHistoryTime(from), formatHistoryTime(to), count, observations)
	return err
}

type historySourceFileFlags []string

func (values *historySourceFileFlags) String() string { return strings.Join(*values, ",") }
func (values *historySourceFileFlags) Set(value string) error {
	*values = append(*values, value)
	return nil
}

func historyRewritePlanCommand(ctx context.Context, args []string, out io.Writer) error {
	var configFile, tempDirectory, outputFormat, artifactPath, verifyPlanPath, confirmPlanID string
	var sourceFiles historySourceFileFlags
	flags := flag.NewFlagSet("history rewrite-plan", flag.ContinueOnError)
	flags.SetOutput(out)
	flags.StringVar(&configFile, "config", configPath(), "YAML 0.9 configuration")
	flags.Var(&sourceFiles, "source-file", "explicit input file as SOURCE=ABS_PATH; repeat for every file source")
	flags.StringVar(&tempDirectory, "temp-directory", "", "existing directory for bounded external-sort chunks")
	flags.StringVar(&outputFormat, "format", "json", "output format: json or text")
	flags.StringVar(&artifactPath, "out", "", "atomically save a confirmation-bound rewrite plan artifact")
	flags.StringVar(&verifyPlanPath, "verify-plan", "", "rebuild and verify a saved rewrite plan artifact")
	flags.StringVar(&confirmPlanID, "confirm-plan", "", "expected plan ID for --verify-plan")
	if err := flags.Parse(args); err != nil {
		return err
	}
	if flags.NArg() != 0 {
		return fmt.Errorf("unexpected arguments: %v", flags.Args())
	}
	if outputFormat != "json" && outputFormat != "text" {
		return fmt.Errorf("--format must be json or text")
	}
	if (verifyPlanPath == "") != (confirmPlanID == "") {
		return fmt.Errorf("--verify-plan and --confirm-plan must be provided together")
	}
	if verifyPlanPath != "" && artifactPath != "" {
		return fmt.Errorf("--verify-plan cannot be combined with --out")
	}
	if verifyPlanPath != "" && !filepath.IsAbs(verifyPlanPath) {
		return fmt.Errorf("--verify-plan must be an absolute path")
	}
	_, yamlConfig, err := loadHistoryImportConfig(configFile)
	if err != nil {
		return err
	}
	if yamlConfig == nil {
		return fmt.Errorf("history rewrite-plan requires YAML 0.9 configuration")
	}
	manifest := make(map[string][]string, len(sourceFiles))
	for _, value := range sourceFiles {
		sourceID, path, ok := strings.Cut(value, "=")
		if !ok || sourceID == "" || path == "" || !filepath.IsAbs(path) {
			return fmt.Errorf("--source-file must be SOURCE=ABS_PATH with a non-empty source ID and absolute path")
		}
		manifest[sourceID] = append(manifest[sourceID], path)
	}
	if len(manifest) != len(yamlConfig.Sources) {
		return fmt.Errorf("--source-file must explicitly cover every configured file source")
	}
	for sourceID := range yamlConfig.Sources {
		if len(manifest[sourceID]) == 0 {
			return fmt.Errorf("--source-file is required for source %q", sourceID)
		}
	}
	if artifactPath != "" {
		if !filepath.IsAbs(artifactPath) {
			return fmt.Errorf("--out must be an absolute path")
		}
		protectedPaths := []string{configFile, yamlConfig.System.Database}
		for _, sourcePaths := range manifest {
			protectedPaths = append(protectedPaths, sourcePaths...)
		}
		if err := validateRewritePlanOutput(artifactPath, protectedPaths); err != nil {
			return err
		}
	}
	var verifiedArtifact *history.UniversalRewritePlanArtifact
	if verifyPlanPath != "" {
		stored, err := history.ReadUniversalRewritePlanArtifact(verifyPlanPath)
		if err != nil {
			return err
		}
		verifiedArtifact = &stored
	}

	asOf := time.Now().UTC()
	artifact, err := buildUniversalRewriteArtifact(ctx, *yamlConfig, manifest, tempDirectory, asOf)
	if err != nil {
		return err
	}
	plan := artifact.Plan
	if artifactPath != "" || verifyPlanPath != "" {
		if verifyPlanPath != "" {
			stored := verifiedArtifact
			if stored.PlanID != confirmPlanID {
				return fmt.Errorf("confirmation plan ID does not match artifact")
			}
			if artifact.PlanID != stored.PlanID {
				return fmt.Errorf("rewrite plan is stale: current plan ID is %s", artifact.PlanID)
			}
			_, err = fmt.Fprintf(out, "Plan is current: %s\n", artifact.PlanID)
			return err
		}
		if err := history.WriteUniversalRewritePlanArtifact(artifactPath, artifact); err != nil {
			return err
		}
		_, err = fmt.Fprintf(out, "Plan saved: %s\n", artifact.PlanID)
		return err
	}
	if outputFormat == "json" {
		encoder := json.NewEncoder(out)
		encoder.SetIndent("", "  ")
		return encoder.Encode(plan)
	}
	_, err = fmt.Fprintf(out, "Complete: %t\nRelease missing: %t\nAdd: %s\nKeep: %s\nReplace: %s\nRelease: %s\nPreserve: %s\n",
		plan.Complete, plan.ReleaseMissing, strings.Join(plan.AddFirewallIPs, ","), strings.Join(plan.KeepFirewallIPs, ","), strings.Join(plan.ReplaceFirewallIPs, ","), strings.Join(plan.ReleaseFirewallIPs, ","), strings.Join(plan.PreserveFirewallIPs, ","))
	return err
}

// buildUniversalRewriteArtifact is shared by preview and apply so confirmation
// always covers the same replay, exact lease diff, and current DB snapshot.
func buildUniversalRewriteArtifact(ctx context.Context, cfg config.Config, manifest map[string][]string, tempDirectory string, asOf time.Time) (history.UniversalRewritePlanArtifact, error) {
	projector, err := history.NewUniversalHistoricalLeaseProjector(cfg, asOf)
	if err != nil {
		return history.UniversalRewritePlanArtifact{}, fmt.Errorf("initialize historical lease projection: %w", err)
	}
	snapshot, err := history.ReplayUniversalSnapshot(ctx, history.UniversalSnapshotOptions{YAMLConfig: cfg, SourceFiles: manifest, TempDirectory: tempDirectory, MaxFiles: 1000, MaxInputBytes: 100 << 30, MaxExpandedBytes: 200 << 30, MaxLineBytes: 1 << 20, SortMemoryBytes: 256 << 20, MaxSortBytes: 50 << 30, Consume: func(_ context.Context, d engine.Detection) error { return projector.Add(d) }})
	if err != nil {
		return history.UniversalRewritePlanArtifact{}, fmt.Errorf("rewrite snapshot incomplete; no plan produced: %w", err)
	}
	if !snapshot.Complete {
		return history.UniversalRewritePlanArtifact{}, fmt.Errorf("rewrite snapshot incomplete; no plan produced")
	}
	database, err := storage.OpenReader(cfg.System.Database)
	if err != nil {
		return history.UniversalRewritePlanArtifact{}, fmt.Errorf("read current active firewall leases: %w", err)
	}
	defer database.Close()
	current, err := database.ActiveBlocks(ctx, asOf, 1000)
	if err != nil {
		return history.UniversalRewritePlanArtifact{}, fmt.Errorf("read current active firewall leases: %w", err)
	}
	if len(current) == 1000 {
		return history.UniversalRewritePlanArtifact{}, fmt.Errorf("current firewall lease set reached the 1000-row read limit; refusing to produce a potentially incomplete plan")
	}
	backends := make(map[string]string, len(cfg.Rules))
	for ruleID, rule := range cfg.Rules {
		action := cfg.Actions[rule.Action]
		if action.Type == "firewall" {
			backends[ruleID] = action.Backend
		}
	}
	projection := projector.Projection()
	plan, err := history.PlanUniversalRewriteLeases(projection.Firewall, current, backends, snapshot.Complete, cfg.System.ReleaseMissing)
	if err != nil {
		return history.UniversalRewritePlanArtifact{}, fmt.Errorf("plan firewall rewrite: %w", err)
	}
	plan.AsOf = asOf
	plan.DesiredChallengeLeases = projection.Challenges
	return history.NewUniversalRewritePlanArtifact(cfg, snapshot, current, plan)
}

func validateRewritePlanOutput(output string, protected []string) error {
	if _, err := os.Lstat(output); err == nil {
		return fmt.Errorf("--out destination already exists; refusing to replace it")
	} else if !os.IsNotExist(err) {
		return fmt.Errorf("inspect --out destination: %w", err)
	}
	conflict, err := rewritePlanOutputConflicts(output, protected)
	if err != nil {
		return fmt.Errorf("validate --out path: %w", err)
	}
	if conflict {
		return fmt.Errorf("--out must not replace the config, configured database, or a snapshot input file")
	}
	return nil
}

func rewritePlanOutputConflicts(output string, protected []string) (bool, error) {
	outputTarget, err := canonicalParentTarget(output)
	if err != nil {
		return false, err
	}
	for _, path := range protected {
		protectedTarget, err := canonicalParentTarget(path)
		if err != nil {
			return false, err
		}
		if outputTarget == protectedTarget {
			return true, nil
		}
		if resolved, err := filepath.EvalSymlinks(path); err == nil && outputTarget == filepath.Clean(resolved) {
			return true, nil
		}
	}
	return false, nil
}

// canonicalParentTarget resolves directory aliases but deliberately leaves the
// final component untouched because atomic rename replaces that path entry.
func canonicalParentTarget(path string) (string, error) {
	absolute, err := filepath.Abs(path)
	if err != nil {
		return "", err
	}
	parent, err := filepath.EvalSymlinks(filepath.Dir(absolute))
	if err != nil {
		return "", err
	}
	return filepath.Join(parent, filepath.Base(absolute)), nil
}

func historyCatalogCommand(ctx context.Context, args []string, out io.Writer) error {
	if len(args) > 0 && args[0] == "list" {
		return historyCatalogListCommand(ctx, args[1:], out)
	}
	if len(args) > 0 && args[0] == "traffic" {
		return historyCatalogTrafficCommand(ctx, args[1:], out)
	}
	if len(args) > 0 && args[0] == "detections" {
		return historyCatalogDetectionsCommand(ctx, args[1:], out)
	}
	if len(args) > 0 && args[0] == "coverage" {
		return historyCatalogCoverageCommand(ctx, args[1:], out)
	}
	var catalog, database, replaceImport string
	flags := flag.NewFlagSet("history catalog", flag.ContinueOnError)
	flags.SetOutput(out)
	flags.StringVar(&catalog, "catalog", "", "separate historical coverage catalog SQLite path")
	flags.StringVar(&database, "database", "", "isolated historical result SQLite path")
	flags.StringVar(&replaceImport, "replace-import", "", "explicit catalog import ID to atomically replace")
	if err := flags.Parse(args); err != nil {
		return err
	}
	if flags.NArg() != 0 || catalog == "" || database == "" {
		return fmt.Errorf("usage: logban history catalog --catalog FILE --database FILE")
	}
	var result history.CatalogResult
	var err error
	if replaceImport != "" {
		result, err = history.ReplaceCatalog(ctx, catalog, database, replaceImport)
	} else {
		result, err = history.PublishToCatalog(ctx, catalog, database)
	}
	if err != nil {
		return err
	}
	if result.AlreadyPublished {
		_, err = fmt.Fprintf(out, "Already cataloged: import=%s period=[%s, %s)\n", result.Entry.ImportID, formatHistoryTime(result.Entry.From), formatHistoryTime(result.Entry.To))
		return err
	}
	verb := "Cataloged isolated coverage"
	if replaceImport != "" {
		verb = "Replaced catalog ownership"
	}
	_, err = fmt.Fprintf(out, "%s: import=%s source=%s period=[%s, %s)\n", verb, result.Entry.ImportID, result.Entry.SourceID, formatHistoryTime(result.Entry.From), formatHistoryTime(result.Entry.To))
	return err
}

func historyCatalogCoverageCommand(ctx context.Context, args []string, out io.Writer) error {
	var catalog, sourceID, fromText, toText string
	flags := flag.NewFlagSet("history catalog coverage", flag.ContinueOnError)
	flags.SetOutput(out)
	flags.StringVar(&catalog, "catalog", "", "historical coverage catalog SQLite path")
	flags.StringVar(&sourceID, "source", "", "logical log source ID")
	flags.StringVar(&fromText, "from", "", "inclusive RFC3339 bound")
	flags.StringVar(&toText, "to", "", "exclusive RFC3339 bound")
	if err := flags.Parse(args); err != nil {
		return err
	}
	from, to, err := parseHistoryPeriod(fromText, toText)
	if err != nil {
		return err
	}
	if flags.NArg() != 0 || catalog == "" || sourceID == "" {
		return fmt.Errorf("usage: logban history catalog coverage --catalog FILE --source ID --from RFC3339 --to RFC3339")
	}
	coverage, err := history.ReadCatalogCoverage(ctx, catalog, sourceID, from, to)
	if err != nil {
		return err
	}
	writer := tabwriter.NewWriter(out, 0, 4, 2, ' ', 0)
	fmt.Fprintf(writer, "Catalog ownership for source %q (not live coverage):\n", coverage.SourceID)
	fmt.Fprintln(writer, "STATE\tPERIOD")
	for _, interval := range coverage.Covered {
		fmt.Fprintf(writer, "covered\t[%s, %s)\n", formatHistoryTime(interval.From), formatHistoryTime(interval.To))
	}
	for _, interval := range coverage.Gaps {
		fmt.Fprintf(writer, "gap\t[%s, %s)\n", formatHistoryTime(interval.From), formatHistoryTime(interval.To))
	}
	return writer.Flush()
}

func historyCatalogDetectionsCommand(ctx context.Context, args []string, out io.Writer) error {
	var catalog, fromText, toText string
	var limit int
	flags := flag.NewFlagSet("history catalog detections", flag.ContinueOnError)
	flags.SetOutput(out)
	flags.StringVar(&catalog, "catalog", "", "historical coverage catalog SQLite path")
	flags.StringVar(&fromText, "from", "", "inclusive RFC3339 bound")
	flags.StringVar(&toText, "to", "", "exclusive RFC3339 bound")
	flags.IntVar(&limit, "limit", 100, "maximum detections (1-1000)")
	if err := flags.Parse(args); err != nil {
		return err
	}
	from, to, err := parseHistoryPeriod(fromText, toText)
	if err != nil {
		return err
	}
	if flags.NArg() != 0 || catalog == "" {
		return fmt.Errorf("usage: logban history catalog detections --catalog FILE --from RFC3339 --to RFC3339 [--limit N]")
	}
	detections, err := history.ReadCatalogDetections(ctx, catalog, from, to, limit)
	if err != nil {
		return err
	}
	writer := tabwriter.NewWriter(out, 0, 4, 2, ' ', 0)
	fmt.Fprintln(writer, "TIME\tIMPORT\tSOURCE\tRULE\tIP\tCOUNT\tTHRESHOLD")
	for _, detection := range detections {
		fmt.Fprintf(writer, "%s\t%s\t%s\t%s\t%s\t%d\t%d\n", detection.EventTime.Format(time.RFC3339Nano), detection.ImportID, detection.LogSource, detection.RuleID, detection.TriggerIP, detection.RequestCount, detection.Threshold)
	}
	return writer.Flush()
}

func historyCatalogTrafficCommand(ctx context.Context, args []string, out io.Writer) error {
	var catalog, fromText, toText string
	flags := flag.NewFlagSet("history catalog traffic", flag.ContinueOnError)
	flags.SetOutput(out)
	flags.StringVar(&catalog, "catalog", "", "historical coverage catalog SQLite path")
	flags.StringVar(&fromText, "from", "", "inclusive RFC3339 15-second boundary")
	flags.StringVar(&toText, "to", "", "exclusive RFC3339 15-second boundary")
	if err := flags.Parse(args); err != nil {
		return err
	}
	from, to, err := parseHistoryPeriod(fromText, toText)
	if err != nil {
		return err
	}
	if catalog == "" {
		return fmt.Errorf("usage: logban history catalog traffic --catalog FILE --from RFC3339 --to RFC3339")
	}
	traffic, err := history.ReadCatalogTraffic(ctx, catalog, from, to)
	if err != nil {
		return err
	}
	var requests, matched, bytes, known int64
	for _, sample := range traffic.Samples {
		requests += sample.Requests
		matched += sample.MatchedRequests
		bytes += sample.ResponseBytes
		known += sample.KnownResponseByteRows
	}
	writer := tabwriter.NewWriter(out, 0, 4, 2, ' ', 0)
	fmt.Fprintln(writer, "BUCKET\tREQUESTS\tMATCHED\tBYTES\tKNOWN BYTES")
	for _, sample := range traffic.Samples {
		fmt.Fprintf(writer, "%s\t%d\t%d\t%d\t%d\n", time.Unix(sample.BucketStartUnix, 0).Format(time.RFC3339), sample.Requests, sample.MatchedRequests, sample.ResponseBytes, sample.KnownResponseByteRows)
	}
	fmt.Fprintf(writer, "\nRegistered results: %d; requests: %d; matched: %d; bytes: %d; known byte rows: %d\n", traffic.Entries, requests, matched, bytes, known)
	return writer.Flush()
}

func historyCatalogListCommand(ctx context.Context, args []string, out io.Writer) error {
	var catalog string
	flags := flag.NewFlagSet("history catalog list", flag.ContinueOnError)
	flags.SetOutput(out)
	flags.StringVar(&catalog, "catalog", "", "historical coverage catalog SQLite path")
	if err := flags.Parse(args); err != nil {
		return err
	}
	if flags.NArg() != 0 || catalog == "" {
		return fmt.Errorf("usage: logban history catalog list --catalog FILE")
	}
	entries, err := history.CatalogEntries(ctx, catalog)
	if err != nil {
		return err
	}
	writer := tabwriter.NewWriter(out, 0, 4, 2, ' ', 0)
	fmt.Fprintln(writer, "IMPORT\tSOURCE\tPERIOD\tANALYSIS ID\tSHA-256\tRESULT")
	for _, entry := range entries {
		fmt.Fprintf(writer, "%s\t%s\t[%s, %s)\t%s\t%s\t%s\n", entry.ImportID, entry.SourceID, formatHistoryTime(entry.From), formatHistoryTime(entry.To), entry.AnalysisConfigID, entry.SHA256, entry.ResultPath)
	}
	return writer.Flush()
}

type coverageCandidate struct {
	database string
	item     storage.HistoryImportSummary
}

func historyPreflightCommand(ctx context.Context, args []string, out io.Writer) error {
	var databases []string
	flags := flag.NewFlagSet("history preflight", flag.ContinueOnError)
	flags.SetOutput(out)
	flags.Func("database", "isolated historical SQLite result (repeat at least twice)", func(value string) error { databases = append(databases, value); return nil })
	if err := flags.Parse(args); err != nil {
		return err
	}
	if flags.NArg() != 0 || len(databases) < 2 {
		return fmt.Errorf("usage: logban history preflight --database FILE --database FILE [--database FILE...]")
	}
	candidates := make([]coverageCandidate, 0, len(databases))
	for _, database := range databases {
		reader, err := storage.OpenReader(database)
		if err != nil {
			return err
		}
		imports, readErr := reader.HistoryImports(ctx)
		closeErr := reader.Close()
		if readErr != nil {
			return readErr
		}
		if closeErr != nil {
			return closeErr
		}
		if len(imports) != 1 {
			return fmt.Errorf("%q must contain exactly one historical import", database)
		}
		candidates = append(candidates, coverageCandidate{database, imports[0]})
	}
	if err := preflightCoverage(candidates); err != nil {
		return err
	}
	for _, candidate := range candidates {
		fmt.Fprintf(out, "Eligible: %s source=%s period=[%s, %s) import=%s\n", candidate.database, candidate.item.SourceID, formatHistoryTime(candidate.item.RequestedFrom), formatHistoryTime(candidate.item.RequestedTo), candidate.item.ID)
	}
	_, err := fmt.Fprintln(out, "No overlaps detected. This is a read-only preflight; it does not publish to shared history.")
	return err
}

func preflightCoverage(candidates []coverageCandidate) error {
	if len(candidates) < 2 {
		return fmt.Errorf("at least two historical results are required")
	}
	first := candidates[0].item
	for _, candidate := range candidates {
		item := candidate.item
		if !item.HasRequestedPeriod {
			return fmt.Errorf("%q has no explicit requested period; observed events alone cannot claim coverage", candidate.database)
		}
		if !item.WarmupComplete {
			return fmt.Errorf("%q has incomplete warm-up", candidate.database)
		}
		if item.SourceID != first.SourceID {
			return fmt.Errorf("%q has source %q, want %q", candidate.database, item.SourceID, first.SourceID)
		}
		if item.AnalysisConfigID == "" || item.AnalysisConfigID != first.AnalysisConfigID {
			return fmt.Errorf("%q has a different analysis config identity", candidate.database)
		}
	}
	sort.Slice(candidates, func(i, j int) bool { return candidates[i].item.RequestedFrom.Before(candidates[j].item.RequestedFrom) })
	for i := 1; i < len(candidates); i++ {
		previous, current := candidates[i-1], candidates[i]
		if current.item.RequestedFrom.Before(previous.item.RequestedTo) {
			return fmt.Errorf("coverage overlap: %q [%s, %s) and %q [%s, %s)", previous.database, formatHistoryTime(previous.item.RequestedFrom), formatHistoryTime(previous.item.RequestedTo), current.database, formatHistoryTime(current.item.RequestedFrom), formatHistoryTime(current.item.RequestedTo))
		}
	}
	return nil
}

func historyReportCommand(ctx context.Context, args []string, out io.Writer) error {
	var database string
	flags := flag.NewFlagSet("history report", flag.ContinueOnError)
	flags.SetOutput(out)
	flags.StringVar(&database, "database", "", "isolated historical SQLite result")
	if err := flags.Parse(args); err != nil {
		return err
	}
	if flags.NArg() != 0 || database == "" {
		return fmt.Errorf("usage: logban history report --database FILE")
	}
	reader, err := storage.OpenReader(database)
	if err != nil {
		return err
	}
	defer reader.Close()
	imports, err := reader.HistoryImports(ctx)
	if err != nil {
		return err
	}
	if len(imports) == 0 {
		return fmt.Errorf("database contains no historical imports")
	}
	for _, item := range imports {
		coverage := "Coverage: observed events only; not eligible for shared-history ownership"
		if item.HasRequestedPeriod {
			coverage = fmt.Sprintf("Requested period: [%s, %s); warm-up from %s; complete: %t", formatHistoryTime(item.RequestedFrom), formatHistoryTime(item.RequestedTo), formatHistoryTime(item.WarmupFrom), item.WarmupComplete)
		}
		if _, err := fmt.Fprintf(out, "Import ID: %s\nSource: %s\nCreated: %s\nEvents: %s — %s\n%s\nFiles: %d; lines: %d; parsed: %d; ignored: %d; malformed: %d\n", item.ID, item.SourceID, item.CreatedAt.Format(time.RFC3339), formatHistoryTime(item.FirstEvent), formatHistoryTime(item.LastEvent), coverage, item.Files, item.Lines, item.Parsed, item.Ignored, item.Malformed); err != nil {
			return err
		}
	}
	counts, err := reader.HistoryRuleCounts(ctx)
	if err != nil {
		return err
	}
	if _, err := fmt.Fprintln(out, "Detections by rule:"); err != nil {
		return err
	}
	for _, count := range counts {
		if _, err := fmt.Fprintf(out, "  %s\t%d\n", count.RuleID, count.Count); err != nil {
			return err
		}
	}
	return nil
}

func historyImportCommand(ctx context.Context, args []string, out io.Writer) error {
	var configFile, sourceID, directory, nameRegex, outputPath, order, timezone, tempDirectory, fromText, toText, filenameTimeRegex, filenameTimeLayout string
	var syslogYear, maxFiles, maxLineBytes int
	var maxInputBytes, maxExpandedBytes, sortMemoryBytes, maxSortBytes, allowMalformed int64
	f := flag.NewFlagSet("history import", flag.ContinueOnError)
	f.SetOutput(out)
	f.StringVar(&configFile, "config", configPath(), "JSON 0.8 or YAML 0.9 configuration whose source and rules are snapshotted")
	f.StringVar(&sourceID, "source", "", "configured logical log source")
	f.StringVar(&directory, "directory", "", "absolute directory containing archived logs")
	f.StringVar(&nameRegex, "name-regex", "", "Go RE2 expression matched against base filenames")
	f.StringVar(&outputPath, "output", "", "new isolated SQLite database (must not exist)")
	f.StringVar(&order, "order", history.OrderNatural, "discovery order: natural, lexical, first-event, or filename-time")
	f.StringVar(&filenameTimeRegex, "filename-time-regex", "", "RE2 with one capture group for timestamp in a base filename")
	f.StringVar(&filenameTimeLayout, "filename-time-layout", "", "Go time layout for --filename-time-regex capture")
	f.StringVar(&timezone, "timezone", "", "IANA timezone for records without an offset")
	f.IntVar(&syslogYear, "syslog-year", 0, "explicit year for legacy syslog records")
	f.IntVar(&maxFiles, "max-files", 1000, "maximum matched files")
	f.Int64Var(&maxInputBytes, "max-input-bytes", 100<<30, "maximum total compressed/input bytes")
	f.Int64Var(&maxExpandedBytes, "max-expanded-bytes", 200<<30, "maximum total expanded bytes")
	f.IntVar(&maxLineBytes, "max-line-bytes", 1<<20, "maximum bytes in one log line")
	f.Int64Var(&sortMemoryBytes, "sort-memory-bytes", 256<<20, "approximate in-memory external-sort chunk size")
	f.Int64Var(&maxSortBytes, "max-sort-bytes", 50<<30, "maximum temporary external-sort disk usage")
	f.StringVar(&tempDirectory, "temp-directory", "", "existing directory for external-sort chunks (defaults beside output)")
	f.Int64Var(&allowMalformed, "allow-malformed", 0, "explicit maximum malformed lines which may be skipped")
	f.StringVar(&fromText, "from", "", "period start, inclusive (RFC3339; requires --to)")
	f.StringVar(&toText, "to", "", "period end, exclusive (RFC3339; requires --from)")
	if err := f.Parse(args); err != nil {
		return err
	}
	if f.NArg() != 0 {
		return fmt.Errorf("unexpected arguments: %v", f.Args())
	}
	from, to, err := parseHistoryPeriod(fromText, toText)
	if err != nil {
		return err
	}
	cfg, yamlConfig, err := loadHistoryImportConfig(configFile)
	if err != nil {
		return err
	}
	var location *time.Location
	if timezone != "" {
		location, err = time.LoadLocation(timezone)
		if err != nil {
			return fmt.Errorf("load timezone %q: %w", timezone, err)
		}
	}
	fmt.Fprintf(out, "Historical import started: source=%s output=%s; actions and live database are disabled.\n", sourceID, outputPath)
	importOptions := history.ImportOptions{
		Config: cfg, SourceID: sourceID, Directory: directory, NameRegex: nameRegex, OutputPath: outputPath,
		Order: order, Location: location, SyslogYear: syslogYear, MaxFiles: maxFiles,
		MaxInputBytes: maxInputBytes, MaxExpandedBytes: maxExpandedBytes, MaxLineBytes: maxLineBytes,
		SortMemoryBytes: sortMemoryBytes, MaxSortBytes: maxSortBytes, TempDirectory: tempDirectory, AllowMalformed: allowMalformed,
		From: from, To: to,
		FilenameTimeRegex: filenameTimeRegex, FilenameTimeLayout: filenameTimeLayout,
		Progress: func(progress history.ImportProgress) {
			if progress.Stage == "read-sort" {
				fmt.Fprintf(out, "Read/sorted files: %d; lines: %d; parsed: %d\n", progress.Files, progress.Lines, progress.Parsed)
			} else {
				fmt.Fprintf(out, "Analyzed: %d/%d events; detections: %d\n", progress.Processed, progress.Parsed, progress.Detections)
			}
		},
	}
	var result history.ImportResult
	if yamlConfig != nil {
		result, err = history.ImportUniversal(ctx, history.UniversalImportOptions{ImportOptions: importOptions, YAMLConfig: *yamlConfig})
	} else {
		result, err = history.Import(ctx, importOptions)
	}
	if err != nil {
		return err
	}
	_, err = fmt.Fprintf(out, "Published %s\nImport ID: %s\nFiles: %d; lines: %d; parsed: %d; ignored: %d; malformed: %d; published events: %d; warm-up events: %d; detections: %d\nInput period: %s — %s\n",
		result.OutputPath, result.ImportID, result.Files, result.Lines, result.Parsed, result.Ignored, result.Malformed,
		result.Published, result.Warmup, result.Detections, formatHistoryTime(result.FirstEvent), formatHistoryTime(result.LastEvent))
	if err != nil {
		return err
	}
	if !result.From.IsZero() {
		_, err = fmt.Fprintf(out, "Published period: [%s, %s); warm-up from %s; complete: %t\n",
			formatHistoryTime(result.From), formatHistoryTime(result.To), formatHistoryTime(result.WarmupFrom), result.WarmupComplete)
	}
	return err
}

func loadHistoryImportConfig(path string) (config.LegacyConfig, *config.Config, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return config.LegacyConfig{}, nil, fmt.Errorf("read configuration %q: %w", path, err)
	}
	trimmed := bytes.TrimSpace(data)
	if len(trimmed) > 0 && trimmed[0] == '{' {
		if !json.Valid(trimmed) {
			legacy, err := config.LoadLegacy(path)
			return legacy, nil, err
		}
		var topLevel map[string]json.RawMessage
		if err := json.Unmarshal(trimmed, &topLevel); err != nil {
			return config.LegacyConfig{}, nil, fmt.Errorf("inspect configuration %q: %w", path, err)
		}
		if _, isYAML09 := topLevel["system"]; !isYAML09 {
			legacy, err := config.LoadLegacy(path)
			return legacy, nil, err
		}
	}
	yamlConfig, err := config.Decode(bytes.NewReader(data))
	if err != nil {
		return config.LegacyConfig{}, nil, fmt.Errorf("load YAML 0.9 configuration %q: %w", path, err)
	}
	return config.LegacyConfig{}, &yamlConfig, nil
}

func parseHistoryPeriod(fromText, toText string) (time.Time, time.Time, error) {
	if fromText == "" && toText == "" {
		return time.Time{}, time.Time{}, nil
	}
	if fromText == "" || toText == "" {
		return time.Time{}, time.Time{}, fmt.Errorf("--from and --to must be supplied together")
	}
	from, err := time.Parse(time.RFC3339, fromText)
	if err != nil {
		return time.Time{}, time.Time{}, fmt.Errorf("parse --from as RFC3339: %w", err)
	}
	to, err := time.Parse(time.RFC3339, toText)
	if err != nil {
		return time.Time{}, time.Time{}, fmt.Errorf("parse --to as RFC3339: %w", err)
	}
	if !from.Before(to) {
		return time.Time{}, time.Time{}, fmt.Errorf("history period must satisfy --from < --to")
	}
	return from, to, nil
}

func historyPreviewCommand(ctx context.Context, args []string, out io.Writer) error {
	var directory, nameRegex, format, logFormat, order, timezone, filenameTimeRegex, filenameTimeLayout string
	var syslogYear, maxFiles, maxLineBytes int
	var maxInputBytes, maxExpandedBytes int64
	f := flag.NewFlagSet("history preview", flag.ContinueOnError)
	f.SetOutput(out)
	f.StringVar(&directory, "directory", "", "absolute directory containing logs")
	f.StringVar(&nameRegex, "name-regex", "", "Go RE2 expression matched against base filenames")
	f.StringVar(&format, "format", parser.FormatNginxCombined, "configured log format")
	f.StringVar(&logFormat, "log-format", "", "nginx_custom log_format")
	f.StringVar(&order, "order", history.OrderNatural, "file order: natural, lexical, first-event, or filename-time")
	f.StringVar(&filenameTimeRegex, "filename-time-regex", "", "RE2 with one capture group for timestamp in a base filename")
	f.StringVar(&filenameTimeLayout, "filename-time-layout", "", "Go time layout for --filename-time-regex capture")
	f.StringVar(&timezone, "timezone", "", "IANA timezone for records without an offset")
	f.IntVar(&syslogYear, "syslog-year", 0, "explicit year for legacy syslog records")
	f.IntVar(&maxFiles, "max-files", 1000, "maximum matched files")
	f.Int64Var(&maxInputBytes, "max-input-bytes", 100<<30, "maximum total compressed/input bytes")
	f.Int64Var(&maxExpandedBytes, "max-expanded-bytes", 200<<30, "maximum total expanded bytes")
	f.IntVar(&maxLineBytes, "max-line-bytes", 1<<20, "maximum bytes in one log line")
	if err := f.Parse(args); err != nil {
		return err
	}
	if f.NArg() != 0 {
		return fmt.Errorf("unexpected arguments: %v", f.Args())
	}
	var location *time.Location
	if timezone != "" {
		loaded, err := time.LoadLocation(timezone)
		if err != nil {
			return fmt.Errorf("load timezone %q: %w", timezone, err)
		}
		location = loaded
	}
	report, err := history.Preview(ctx, history.PreviewOptions{
		Directory: directory, NameRegex: nameRegex, Format: format, LogFormat: logFormat,
		Order: order, Location: location, SyslogYear: syslogYear, MaxFiles: maxFiles,
		FilenameTimeRegex: filenameTimeRegex, FilenameTimeLayout: filenameTimeLayout,
		MaxInputBytes: maxInputBytes, MaxExpandedBytes: maxExpandedBytes, MaxLineBytes: maxLineBytes,
	})
	if err != nil {
		return err
	}
	writer := tabwriter.NewWriter(out, 0, 4, 2, ' ', 0)
	fmt.Fprintln(writer, "#\tFILE\tBYTES\tTYPE\tLINES\tPARSED\tIGNORED\tMALFORMED\tFIRST EVENT\tLAST EVENT\tUNSORTED\tERROR")
	errorsFound := 0
	for index, file := range report.Files {
		kind := "text"
		if file.Compressed {
			kind = "gzip"
		}
		errorText := "-"
		if file.Err != nil {
			errorText = file.Err.Error()
			errorsFound++
		}
		fmt.Fprintf(writer, "%d\t%s\t%d\t%s\t%d\t%d\t%d\t%d\t%s\t%s\t%d\t%s\n",
			index+1, file.Path, file.Size, kind, file.Lines, file.Parsed, file.Ignored, file.Malformed,
			formatHistoryTime(file.FirstEvent), formatHistoryTime(file.LastEvent), file.OutOfOrderLines, errorText)
	}
	fmt.Fprintf(writer, "\nMatched %d files (%d input bytes); read %d expanded bytes; parsed %d, ignored %d, malformed %d of %d lines; adjacent overlaps: %d.\n",
		len(report.Files), report.TotalSize, report.ExpandedBytes, report.Parsed, report.Ignored, report.Malformed, report.Lines, report.Overlapping)
	estimate := report.ExpandedBytes * 4
	if estimate < 256<<20 {
		estimate = 256 << 20
	}
	fmt.Fprintf(writer, "Conservative sort/output estimate: %d bytes plus 1073741824 bytes reserve on each selected filesystem.\n", estimate)
	fmt.Fprintf(writer, "Filename regex scope: %s. No data was imported.\n", report.NameMatchScope)
	if err := writer.Flush(); err != nil {
		return err
	}
	if errorsFound > 0 {
		return fmt.Errorf("preview found read errors in %d files", errorsFound)
	}
	return nil
}

func formatHistoryTime(value time.Time) string {
	if value.IsZero() {
		return "-"
	}
	return value.Format(time.RFC3339)
}
