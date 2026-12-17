package history

import (
	"bufio"
	"compress/gzip"
	"container/heap"
	"context"
	"crypto/sha256"
	"encoding/gob"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/it-nsk/logban/internal/config"
	"github.com/it-nsk/logban/internal/engine"
	"github.com/it-nsk/logban/internal/metrics"
	"github.com/it-nsk/logban/internal/parser"
	"github.com/it-nsk/logban/internal/request"
	"github.com/it-nsk/logban/internal/storage"
)

// UniversalImportOptions configures an isolated history replay using the YAML
// 0.9 event and rule model. The embedded options carry archive/resource bounds;
// their legacy Config field is ignored.
type UniversalImportOptions struct {
	ImportOptions
	YAMLConfig config.YAML09Config
}

type universalSortRecord struct {
	TimestampUnixNano int64
	EventJSON         []byte
	SourceID          string
	FileOrdinal       int
	LineNumber        int64
	ParserID          string
	LineEventIndex    int
	LineEventCount    int
	LineMetricsJSON   []byte
}

type universalLineKey struct {
	FileOrdinal int
	LineNumber  int64
}

type universalLineState struct {
	Remaining int
	Metrics   metrics.UniversalLineMetrics
	Matched   bool
	Eligible  bool
}

type universalChunkStream struct {
	file    *os.File
	decoder *gob.Decoder
	record  universalSortRecord
}
type universalMergeHeap []*universalChunkStream

func (items universalMergeHeap) Len() int { return len(items) }
func (items universalMergeHeap) Less(i, j int) bool {
	return universalRecordLess(items[i].record, items[j].record)
}
func (items universalMergeHeap) Swap(i, j int) { items[i], items[j] = items[j], items[i] }
func (items *universalMergeHeap) Push(value any) {
	*items = append(*items, value.(*universalChunkStream))
}
func (items *universalMergeHeap) Pop() any {
	old := *items
	last := old[len(old)-1]
	*items = old[:len(old)-1]
	return last
}

// ImportUniversal runs YAML 0.9 replay into a new isolated SQLite result.
// It shares discovery, limits, and atomic publication rules with Import while
// keeping UniversalEvent payloads in a JSON codec for the external sort.
func ImportUniversal(ctx context.Context, options UniversalImportOptions) (ImportResult, error) {
	base := options.ImportOptions
	if err := validateUniversalImportOptions(base, options.YAMLConfig.System.Database); err != nil {
		return ImportResult{}, err
	}
	source, ok := options.YAMLConfig.Sources[base.SourceID]
	if !ok {
		return ImportResult{}, fmt.Errorf("unknown YAML 0.9 source %q", base.SourceID)
	}
	compiledParser, err := source.CompileParser(base.SourceID)
	if err != nil {
		return ImportResult{}, fmt.Errorf("configure YAML 0.9 parser: %w", err)
	}
	ruleEngine, err := options.YAMLConfig.BuildUniversalEngine()
	if err != nil {
		return ImportResult{}, fmt.Errorf("initialize YAML 0.9 engine: %w", err)
	}
	preview := PreviewOptions{
		Directory: base.Directory, AllowedRoots: base.AllowedRoots, NameRegex: base.NameRegex,
		Order: base.Order, FilenameTimeRegex: base.FilenameTimeRegex, FilenameTimeLayout: base.FilenameTimeLayout,
		Location: base.Location, SyslogYear: base.SyslogYear, MaxFiles: base.MaxFiles,
		MaxInputBytes: base.MaxInputBytes, MaxExpandedBytes: base.MaxExpandedBytes, MaxLineBytes: base.MaxLineBytes,
	}
	files, _, err := discover(preview)
	var liveSnapshot *candidate
	if base.CurrentSnapshotPath != "" {
		if source.Type != "file" || filepath.Clean(base.CurrentSnapshotPath) != filepath.Clean(source.Path) {
			return ImportResult{}, fmt.Errorf("current log snapshot must be the configured file source")
		}
		live, liveErr := openLiveSnapshot(base.CurrentSnapshotPath)
		if liveErr != nil {
			return ImportResult{}, liveErr
		}
		liveSnapshot = &live
		defer live.liveSnapshot.Close()
	}
	if err != nil {
		if liveSnapshot == nil || !strings.Contains(err.Error(), "no regular files matched the filename regex") {
			return ImportResult{}, err
		}
		files = nil
	}
	if liveSnapshot != nil {
		if len(files) >= base.MaxFiles {
			return ImportResult{}, fmt.Errorf("current log snapshot exceeds file limit of %d", base.MaxFiles)
		}
		var discoveredBytes int64
		for _, file := range files {
			if os.SameFile(file.info, liveSnapshot.info) {
				return ImportResult{}, fmt.Errorf("current log %q is already matched by --name-regex; exclude it when using --snapshot-current", liveSnapshot.path)
			}
			discoveredBytes += file.size
		}
		if liveSnapshot.size > base.MaxInputBytes-discoveredBytes {
			return ImportResult{}, fmt.Errorf("current log snapshot exceeds input size limit of %d bytes", base.MaxInputBytes)
		}
		files = append(files, *liveSnapshot)
	}
	var inputBytes int64
	for _, file := range files {
		inputBytes += file.size
	}
	estimatedSortBytes := min(inputBytes*8, base.MaxSortBytes)
	if estimatedSortBytes < 256<<20 {
		estimatedSortBytes = min(256<<20, base.MaxSortBytes)
	}
	if base.PreflightBytes > estimatedSortBytes {
		estimatedSortBytes = base.PreflightBytes
	}
	tempRoot := base.TempDirectory
	if tempRoot == "" {
		tempRoot = filepath.Dir(base.OutputPath)
	}
	if err := preflightWorkspace(tempRoot, estimatedSortBytes); err != nil {
		return ImportResult{}, err
	}
	if filepath.Clean(tempRoot) != filepath.Clean(filepath.Dir(base.OutputPath)) {
		if err := preflightWorkspace(filepath.Dir(base.OutputPath), estimatedSortBytes/2); err != nil {
			return ImportResult{}, fmt.Errorf("output filesystem: %w", err)
		}
	}
	sortDirectory, err := os.MkdirTemp(tempRoot, ".logban-history-sort-universal-")
	if err != nil {
		return ImportResult{}, fmt.Errorf("create sort directory: %w", err)
	}
	defer os.RemoveAll(sortDirectory)
	result := ImportResult{OutputPath: base.OutputPath, Files: int64(len(files))}
	chunks, manifestFiles, err := buildUniversalSortChunks(ctx, files, compiledParser, nil, false, preview, base, sortDirectory, &result)
	if err != nil {
		return ImportResult{}, err
	}
	if result.Parsed == 0 {
		return ImportResult{}, fmt.Errorf("no supported events were parsed; refusing to publish an empty history database")
	}
	maxWindow := maxUniversalRuleWindow(options.YAMLConfig)
	if result.From.IsZero() {
		result.From = result.FirstEvent
		result.To = result.LastEvent.Add(time.Nanosecond)
		result.WarmupFrom = result.From.Add(-maxWindow)
		result.WarmupComplete = false
	}
	if !base.From.IsZero() {
		result.From, result.To = base.From, base.To
		result.WarmupFrom = base.From.Add(-maxWindow)
		result.WarmupComplete = !result.FirstEvent.After(result.WarmupFrom)
	}
	selected := struct {
		Source struct {
			Type   string                        `json:"type"`
			Path   string                        `json:"path"`
			Events map[string]config.YAML09Event `json:"events"`
		} `json:"source"`
		Rules     map[string]config.YAML09Rule   `json:"rules"`
		Actions   map[string]config.YAML09Action `json:"actions"`
		Whitelist []string                       `json:"whitelist"`
	}{
		Source: struct {
			Type   string                        `json:"type"`
			Path   string                        `json:"path"`
			Events map[string]config.YAML09Event `json:"events"`
		}{source.Type, source.Path, source.Events},
		Rules: options.YAMLConfig.Rules, Actions: options.YAMLConfig.Actions,
		Whitelist: canonicalStrings(options.YAMLConfig.System.Whitelist),
	}
	configSnapshot, err := json.Marshal(selected)
	if err != nil {
		return ImportResult{}, fmt.Errorf("encode YAML 0.9 manifest config: %w", err)
	}
	analysisSnapshot, err := json.Marshal(struct {
		RuleAnalysisID string          `json:"rule_analysis_id"`
		Config         json.RawMessage `json:"config"`
	}{engine.AnalysisConfigID(ruleEngine.RuleRevisions()), configSnapshot})
	if err != nil {
		return ImportResult{}, fmt.Errorf("encode YAML 0.9 analysis identity: %w", err)
	}
	analysisHash := sha256.Sum256(analysisSnapshot)
	analysisConfigID := hex.EncodeToString(analysisHash[:])
	manifest := importManifest{
		Version: "history-import-v5-universal", SourceID: base.SourceID, ComparisonRule: base.ComparisonRule,
		ParentImportID: base.ParentImportID, Format: "yaml09", NameRegex: base.NameRegex,
		AnalysisConfigID: analysisConfigID, GlobalIgnoreIPs: canonicalStrings(options.YAMLConfig.System.Whitelist),
		Files: manifestFiles, WarmupComplete: result.WarmupComplete, UniversalConfig: configSnapshot,
		Rules: universalManifestRules(options.YAMLConfig),
	}
	if !result.From.IsZero() {
		manifest.From = result.From.UTC().Format(time.RFC3339Nano)
		manifest.To = result.To.UTC().Format(time.RFC3339Nano)
		manifest.WarmupFrom = result.WarmupFrom.UTC().Format(time.RFC3339Nano)
	}
	if base.Location != nil {
		manifest.Timezone = base.Location.String()
	}
	manifest.SyslogYear = base.SyslogYear
	identityDoc, err := json.Marshal(manifest)
	if err != nil {
		return ImportResult{}, fmt.Errorf("encode import identity: %w", err)
	}
	identity := sha256.Sum256(identityDoc)
	result.ImportID = hex.EncodeToString(identity[:])
	manifest.ImportID = result.ImportID
	manifestDocument, err := json.Marshal(manifest)
	if err != nil {
		return ImportResult{}, fmt.Errorf("encode import manifest: %w", err)
	}
	return finishUniversalImport(ctx, base, ruleEngine, result, chunks, manifestDocument, analysisConfigID)
}

func validateUniversalImportOptions(options ImportOptions, configuredDatabase string) error {
	if options.SourceID == "" {
		return fmt.Errorf("source ID must not be empty")
	}
	if !filepath.IsAbs(options.OutputPath) {
		return fmt.Errorf("output SQLite path must be absolute")
	}
	if configuredDatabase != "" && filepath.Clean(options.OutputPath) == filepath.Clean(configuredDatabase) {
		return fmt.Errorf("output path must not be the configured live database")
	}
	if _, err := os.Lstat(options.OutputPath); err == nil {
		return fmt.Errorf("output path %q already exists; refusing to overwrite", options.OutputPath)
	} else if !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("inspect output path: %w", err)
	}
	if options.SortMemoryBytes < 1 || options.MaxSortBytes < 1 || options.AllowMalformed < 0 {
		return fmt.Errorf("sort limits must be positive and allow-malformed must not be negative")
	}
	if options.From.IsZero() != options.To.IsZero() || (!options.From.IsZero() && !options.From.Before(options.To)) {
		return fmt.Errorf("history period must satisfy from < to and include both bounds")
	}
	return validateOptions(PreviewOptions{Directory: options.Directory, AllowedRoots: options.AllowedRoots, NameRegex: options.NameRegex, Order: options.Order, FilenameTimeRegex: options.FilenameTimeRegex, FilenameTimeLayout: options.FilenameTimeLayout, MaxFiles: options.MaxFiles, MaxInputBytes: options.MaxInputBytes, MaxExpandedBytes: options.MaxExpandedBytes, MaxLineBytes: options.MaxLineBytes})
}

func maxUniversalRuleWindow(cfg config.YAML09Config) time.Duration {
	var maximum time.Duration
	for _, rule := range cfg.Rules {
		if rule.Window > maximum {
			maximum = rule.Window
		}
	}
	return maximum
}

func universalManifestRules(cfg config.YAML09Config) []manifestRule {
	ids := make([]string, 0, len(cfg.Rules))
	for id := range cfg.Rules {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	result := make([]manifestRule, 0, len(ids))
	for _, id := range ids {
		rule := cfg.Rules[id]
		result = append(result, manifestRule{ID: id, Type: "universal", LogSource: rule.Event, PathRegex: universalRuleJSON(rule), WindowNS: int64(rule.Window), Threshold: rule.Threshold, GroupBy: strings.Join(rule.GroupBy, ",")})
	}
	return result
}

func universalRuleJSON(rule config.YAML09Rule) string {
	data, _ := json.Marshal(rule)
	return string(data)
}

func buildUniversalSortChunks(ctx context.Context, files []candidate, logParser *parser.YAML09SourceParser, sourceParsers map[string]*parser.YAML09SourceParser, strictParsing bool, preview PreviewOptions, options ImportOptions, directory string, result *ImportResult) ([]string, []manifestFile, error) {
	var records []universalSortRecord
	var memoryBytes, diskBytes int64
	var chunks []string
	manifests := make([]manifestFile, 0, len(files))
	remainingExpanded := preview.MaxExpandedBytes
	flush := func() error {
		if len(records) == 0 {
			return nil
		}
		sort.Slice(records, func(i, j int) bool { return universalRecordLess(records[i], records[j]) })
		path, size, err := writeUniversalChunk(directory, records)
		if err != nil {
			return err
		}
		diskBytes += size
		if diskBytes > options.MaxSortBytes {
			return fmt.Errorf("external sort exceeds disk limit of %d bytes", options.MaxSortBytes)
		}
		chunks = append(chunks, path)
		records = nil
		memoryBytes = 0
		return historicalYield(ctx, 1000)
	}
	for fileOrdinal, file := range files {
		fileParser := logParser
		if sourceParsers != nil {
			fileParser = sourceParsers[file.sourceID]
		}
		if fileParser == nil {
			return nil, nil, fmt.Errorf("no parser compiled for source %q", file.sourceID)
		}
		if err := ctx.Err(); err != nil {
			return nil, nil, err
		}
		var err error
		opened := file.liveSnapshot
		if opened == nil {
			opened, err = os.Open(file.path)
			if err != nil {
				return nil, nil, fmt.Errorf("open %q: %w", file.path, err)
			}
		}
		closeOpened := func() {
			if file.liveSnapshot == nil {
				_ = opened.Close()
			}
		}
		openedInfo, err := opened.Stat()
		if err != nil || !openedInfo.Mode().IsRegular() || !os.SameFile(file.info, openedInfo) || (file.liveSnapshot == nil && (openedInfo.Size() != file.size || !openedInfo.ModTime().Equal(file.info.ModTime()))) || (file.liveSnapshot != nil && openedInfo.Size() < file.size) {
			closeOpened()
			return nil, nil, fmt.Errorf("file %q changed after discovery", file.path)
		}
		var raw io.Reader = opened
		if file.liveSnapshot != nil {
			if _, err := opened.Seek(0, io.SeekStart); err != nil {
				return nil, nil, fmt.Errorf("rewind current log snapshot %q: %w", file.path, err)
			}
			raw = io.LimitReader(opened, file.size)
		}
		hasher := sha256.New()
		physical := io.TeeReader(raw, hasher)
		var source io.Reader = physical
		var gz *gzip.Reader
		if file.compressed {
			gz, err = gzip.NewReader(physical)
			if err != nil {
				closeOpened()
				return nil, nil, fmt.Errorf("open gzip %q: %w", file.path, err)
			}
			source = gz
		}
		limited := &io.LimitedReader{R: source, N: remainingExpanded + 1}
		scanner := bufio.NewScanner(limited)
		scanner.Buffer(make([]byte, min(preview.MaxLineBytes, 64*1024)), preview.MaxLineBytes)
		var lineNumber int64
		for scanner.Scan() {
			lineNumber++
			result.Lines++
			if err := historicalYield(ctx, result.Lines); err != nil {
				closeOpened()
				return nil, nil, err
			}
			if err := ctx.Err(); err != nil {
				closeOpened()
				return nil, nil, err
			}
			line := scanner.Text()
			parsed := fileParser.ParseRecords(line, parser.YAML09ParseContext{Location: options.Location, Year: options.SyslogYear})
			if !parsed.Matched {
				result.Ignored++
				continue
			}
			if strictParsing && len(parsed.Errors) != 0 {
				closeOpened()
				return nil, nil, fmt.Errorf("parse failure at %s:%d: %w", file.path, lineNumber, parsed.Errors[0])
			}
			if len(parsed.Events) == 0 {
				result.Malformed++
				if !options.CountMalformedOnly && result.Malformed > options.AllowMalformed {
					closeOpened()
					return nil, nil, fmt.Errorf("malformed line allowance exceeded at %s:%d (%d > %d)", file.path, lineNumber, result.Malformed, options.AllowMalformed)
				}
				continue
			}
			lineMetrics, metricsErr := metrics.ResolveUniversalLineMetrics(parsed.Events)
			if metricsErr != nil {
				closeOpened()
				return nil, nil, fmt.Errorf("resolve line metrics at %s:%d: %w", file.path, lineNumber, metricsErr)
			}
			lineMetricsJSON, encodeErr := json.Marshal(lineMetrics)
			if encodeErr != nil {
				closeOpened()
				return nil, nil, fmt.Errorf("encode universal line metrics at %s:%d: %w", file.path, lineNumber, encodeErr)
			}
			sort.Slice(parsed.Events, func(i, j int) bool {
				if parsed.Events[i].Timestamp.Equal(parsed.Events[j].Timestamp) {
					return parsed.Events[i].ParserID < parsed.Events[j].ParserID
				}
				return parsed.Events[i].Timestamp.Before(parsed.Events[j].Timestamp)
			})
			result.Parsed += int64(len(parsed.Events))
			for index, event := range parsed.Events {
				encoded, encodeErr := json.Marshal(event)
				if encodeErr != nil {
					closeOpened()
					return nil, nil, fmt.Errorf("encode universal sort event at %s:%d: %w", file.path, lineNumber, encodeErr)
				}
				record := universalSortRecord{
					TimestampUnixNano: event.Timestamp.UnixNano(), EventJSON: encoded,
					SourceID:    event.SourceID,
					FileOrdinal: fileOrdinal, LineNumber: lineNumber, ParserID: event.ParserID,
					LineEventIndex: index, LineEventCount: len(parsed.Events), LineMetricsJSON: lineMetricsJSON,
				}
				records = append(records, record)
				memoryBytes += int64(len(encoded) + len(lineMetricsJSON) + 96)
				if result.FirstEvent.IsZero() || event.Timestamp.Before(result.FirstEvent) {
					result.FirstEvent = event.Timestamp
				}
				if result.LastEvent.IsZero() || event.Timestamp.After(result.LastEvent) {
					result.LastEvent = event.Timestamp
				}
			}
			if memoryBytes >= options.SortMemoryBytes {
				if err := flush(); err != nil {
					closeOpened()
					return nil, nil, err
				}
			}
		}
		expanded := remainingExpanded + 1 - limited.N
		remainingExpanded -= min(expanded, remainingExpanded)
		if limited.N <= 0 {
			closeOpened()
			return nil, nil, fmt.Errorf("expanded data exceeds limit of %d bytes", preview.MaxExpandedBytes)
		}
		if err := scanner.Err(); err != nil {
			closeOpened()
			return nil, nil, fmt.Errorf("read %q: %w", file.path, err)
		}
		if gz != nil {
			if err := gz.Close(); err != nil {
				closeOpened()
				return nil, nil, fmt.Errorf("close gzip %q: %w", file.path, err)
			}
		}
		if file.liveSnapshot == nil {
			if _, err := io.Copy(io.Discard, physical); err != nil {
				closeOpened()
				return nil, nil, fmt.Errorf("fingerprint %q: %w", file.path, err)
			}
		}
		finalInfo, err := opened.Stat()
		if err != nil || (file.liveSnapshot == nil && (finalInfo.Size() != openedInfo.Size() || !finalInfo.ModTime().Equal(openedInfo.ModTime()))) || (file.liveSnapshot != nil && finalInfo.Size() < file.size) {
			closeOpened()
			return nil, nil, fmt.Errorf("file %q changed while it was being read", file.path)
		}
		if file.liveSnapshot == nil {
			if err := opened.Close(); err != nil {
				return nil, nil, fmt.Errorf("close %q: %w", file.path, err)
			}
		}
		manifests = append(manifests, manifestFile{Path: file.path, Size: file.size, SHA256: hex.EncodeToString(hasher.Sum(nil))})
	}
	if err := flush(); err != nil {
		return nil, nil, err
	}
	return chunks, manifests, nil
}

func universalRecordLess(a, b universalSortRecord) bool {
	if a.TimestampUnixNano != b.TimestampUnixNano {
		return a.TimestampUnixNano < b.TimestampUnixNano
	}
	if a.FileOrdinal != b.FileOrdinal {
		return a.FileOrdinal < b.FileOrdinal
	}
	if a.LineNumber != b.LineNumber {
		return a.LineNumber < b.LineNumber
	}
	if a.SourceID != b.SourceID {
		return a.SourceID < b.SourceID
	}
	return a.ParserID < b.ParserID
}

func writeUniversalChunk(directory string, records []universalSortRecord) (string, int64, error) {
	file, err := os.CreateTemp(directory, "chunk-universal-*.gob")
	if err != nil {
		return "", 0, err
	}
	path := file.Name()
	writer := bufio.NewWriterSize(file, 256*1024)
	encoder := gob.NewEncoder(writer)
	for i := range records {
		if err := encoder.Encode(&records[i]); err != nil {
			file.Close()
			return "", 0, fmt.Errorf("encode universal sort chunk: %w", err)
		}
	}
	if err := writer.Flush(); err != nil {
		file.Close()
		return "", 0, err
	}
	if err := file.Sync(); err != nil {
		file.Close()
		return "", 0, err
	}
	info, err := file.Stat()
	if err != nil {
		file.Close()
		return "", 0, err
	}
	if err := file.Close(); err != nil {
		return "", 0, err
	}
	return path, info.Size(), nil
}

func mergeUniversalChunks(ctx context.Context, paths []string, consume func(universalSortRecord) error) error {
	streams := make([]*universalChunkStream, 0, len(paths))
	queue := universalMergeHeap{}
	defer func() {
		for _, stream := range streams {
			_ = stream.file.Close()
		}
	}()
	for _, path := range paths {
		file, err := os.Open(path)
		if err != nil {
			return fmt.Errorf("open universal sort chunk: %w", err)
		}
		stream := &universalChunkStream{file: file, decoder: gob.NewDecoder(bufio.NewReaderSize(file, 256*1024))}
		streams = append(streams, stream)
		if err := stream.decoder.Decode(&stream.record); err != nil {
			if errors.Is(err, io.EOF) {
				continue
			}
			return fmt.Errorf("decode universal sort chunk: %w", err)
		}
		heap.Push(&queue, stream)
	}
	for queue.Len() > 0 {
		if err := ctx.Err(); err != nil {
			return err
		}
		stream := heap.Pop(&queue).(*universalChunkStream)
		if err := consume(stream.record); err != nil {
			return err
		}
		if err := stream.decoder.Decode(&stream.record); err != nil {
			if errors.Is(err, io.EOF) {
				continue
			}
			return fmt.Errorf("decode universal sort chunk: %w", err)
		}
		heap.Push(&queue, stream)
	}
	return nil
}

func finishUniversalImport(ctx context.Context, options ImportOptions, ruleEngine *engine.UniversalEngine, result ImportResult, chunks []string, manifestDocument []byte, analysisConfigID string) (ImportResult, error) {
	stagingPath, err := newStagingPath(options.OutputPath)
	if err != nil {
		return ImportResult{}, err
	}
	published := false
	defer func() {
		if !published {
			removeSQLiteFiles(stagingPath)
		}
	}()
	store, err := storage.Open(stagingPath)
	if err != nil {
		return ImportResult{}, fmt.Errorf("open staging database: %w", err)
	}
	batch, err := store.BeginHistoryBatch(ctx, result.ImportID)
	if err != nil {
		store.Close()
		return ImportResult{}, err
	}
	collector := metrics.NewCollector()
	var processed int64
	lineStates := make(map[universalLineKey]*universalLineState)
	maxPendingLines := int(options.SortMemoryBytes / 256)
	if maxPendingLines < 1024 {
		maxPendingLines = 1024
	}
	processErr := mergeUniversalChunks(ctx, chunks, func(record universalSortRecord) error {
		var event request.UniversalEvent
		if err := json.Unmarshal(record.EventJSON, &event); err != nil {
			return fmt.Errorf("decode universal sorted event: %w", err)
		}
		key := universalLineKey{FileOrdinal: record.FileOrdinal, LineNumber: record.LineNumber}
		state, exists := lineStates[key]
		if !exists {
			if record.LineEventIndex != 0 {
				return fmt.Errorf("universal source-line events arrived out of order at file %d line %d", record.FileOrdinal, record.LineNumber)
			}
			if len(lineStates) >= maxPendingLines {
				return fmt.Errorf("universal source-line metric window exceeded bounded pending limit (%d); reduce timestamp spread among fan-out events or increase sort memory", maxPendingLines)
			}
			var lineMetrics metrics.UniversalLineMetrics
			if err := json.Unmarshal(record.LineMetricsJSON, &lineMetrics); err != nil {
				return fmt.Errorf("decode universal source-line metrics: %w", err)
			}
			state = &universalLineState{Remaining: record.LineEventCount, Metrics: lineMetrics}
			lineStates[key] = state
		}
		finishLine := func() error {
			state.Remaining--
			if state.Remaining < 0 {
				return fmt.Errorf("universal source-line event count underflow at file %d line %d", record.FileOrdinal, record.LineNumber)
			}
			if state.Remaining == 0 {
				if state.Eligible {
					collector.AddUniversalLineMetrics(state.Metrics, state.Matched)
				}
				delete(lineStates, key)
			}
			return nil
		}
		if !options.From.IsZero() && event.Timestamp.Before(result.WarmupFrom) {
			return finishLine()
		}
		if !options.To.IsZero() && !event.Timestamp.Before(options.To) {
			return finishLine()
		}
		evaluations, matched, err := ruleEngine.Process(event)
		if err != nil {
			return fmt.Errorf("process sorted universal event: %w", err)
		}
		processed++
		if err := historicalYield(ctx, processed); err != nil {
			return err
		}
		if !options.From.IsZero() && event.Timestamp.Before(options.From) {
			result.Warmup++
			return finishLine()
		}
		result.Published++
		if !event.Timestamp.Before(result.From) && event.Timestamp.Before(result.To) {
			if !state.Eligible || event.Timestamp.Before(state.Metrics.Timestamp) {
				state.Metrics.Timestamp = event.Timestamp
			}
			state.Eligible = true
		}
		state.Matched = state.Matched || matched
		for _, evaluation := range evaluations {
			if evaluation.Detection == nil {
				continue
			}
			if err := batch.RecordUniversalDetection(ctx, *evaluation.Detection, event); err != nil {
				return err
			}
			result.Detections++
		}
		if options.Progress != nil && processed%100_000 == 0 {
			options.Progress(ImportProgress{Stage: "analyze", Files: result.Files, Lines: result.Lines, Parsed: result.Parsed, Processed: processed, Detections: result.Detections})
		}
		return finishLine()
	})
	if options.Progress != nil && processErr == nil {
		options.Progress(ImportProgress{Stage: "analyze", Files: result.Files, Lines: result.Lines, Parsed: result.Parsed, Processed: processed, Detections: result.Detections})
	}
	if processErr == nil && len(lineStates) != 0 {
		processErr = fmt.Errorf("universal source-line sort ended with %d incomplete fan-out lines", len(lineStates))
	}
	if processErr == nil {
		processErr = collector.Flush(ctx, batch)
	}
	if processErr == nil {
		processErr = batch.RecordImport(ctx, storage.HistoryImportRecord{ID: result.ImportID, SourceID: options.SourceID, CreatedAt: time.Now(), FirstEvent: result.FirstEvent, LastEvent: result.LastEvent, Files: result.Files, Lines: result.Lines, Parsed: result.Parsed, Ignored: result.Ignored, Malformed: result.Malformed, ManifestJSON: string(manifestDocument)})
	}
	if processErr == nil {
		processErr = batch.RecordCoverage(ctx, storage.HistoryCoverageRecord{ImportID: result.ImportID, SourceID: options.SourceID, AnalysisConfigID: analysisConfigID, ObservedFrom: result.FirstEvent, ObservedTo: result.LastEvent, RequestedFrom: result.From, RequestedTo: result.To, WarmupFrom: result.WarmupFrom, WarmupComplete: result.WarmupComplete})
	}
	if processErr == nil {
		processErr = batch.Commit()
	} else {
		_ = batch.Rollback()
	}
	closeErr := store.Close()
	if processErr != nil {
		return ImportResult{}, processErr
	}
	if closeErr != nil {
		return ImportResult{}, fmt.Errorf("close staging database: %w", closeErr)
	}
	if err := os.Link(stagingPath, options.OutputPath); err != nil {
		return ImportResult{}, fmt.Errorf("publish history database: %w", err)
	}
	published = true
	_ = os.Remove(stagingPath)
	if directory, err := os.Open(filepath.Dir(options.OutputPath)); err == nil {
		_ = directory.Sync()
		_ = directory.Close()
	}
	return result, nil
}
