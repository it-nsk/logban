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
	FileOrdinal       int
	LineNumber        int64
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
	if err != nil {
		return ImportResult{}, err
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
	chunks, manifestFiles, err := buildUniversalSortChunks(ctx, files, compiledParser, preview, base, sortDirectory, &result)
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
		Source    config.YAML09Source            `json:"source"`
		Rules     map[string]config.YAML09Rule   `json:"rules"`
		Actions   map[string]config.YAML09Action `json:"actions"`
		Whitelist []string                       `json:"whitelist"`
	}{source, options.YAMLConfig.Rules, options.YAMLConfig.Actions, canonicalStrings(options.YAMLConfig.System.Whitelist)}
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

func buildUniversalSortChunks(ctx context.Context, files []candidate, logParser *parser.YAML09SourceParser, preview PreviewOptions, options ImportOptions, directory string, result *ImportResult) ([]string, []manifestFile, error) {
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
		return nil
	}
	for fileOrdinal, file := range files {
		if err := ctx.Err(); err != nil {
			return nil, nil, err
		}
		opened, err := os.Open(file.path)
		if err != nil {
			return nil, nil, fmt.Errorf("open %q: %w", file.path, err)
		}
		openedInfo, err := opened.Stat()
		if err != nil || !openedInfo.Mode().IsRegular() || !os.SameFile(file.info, openedInfo) || openedInfo.Size() != file.size || !openedInfo.ModTime().Equal(file.info.ModTime()) {
			opened.Close()
			return nil, nil, fmt.Errorf("file %q changed after discovery", file.path)
		}
		hasher := sha256.New()
		physical := io.TeeReader(opened, hasher)
		var source io.Reader = physical
		var gz *gzip.Reader
		if file.compressed {
			gz, err = gzip.NewReader(physical)
			if err != nil {
				opened.Close()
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
			if err := ctx.Err(); err != nil {
				opened.Close()
				return nil, nil, err
			}
			line := scanner.Text()
			event, parseErr := logParser.ParseRecord(line, parser.YAML09ParseContext{Location: options.Location, Year: options.SyslogYear})
			if parseErr != nil {
				if parser.IsIgnored(parseErr) {
					result.Ignored++
				} else {
					result.Malformed++
					if !options.CountMalformedOnly && result.Malformed > options.AllowMalformed {
						opened.Close()
						return nil, nil, fmt.Errorf("malformed line allowance exceeded at %s:%d (%d > %d)", file.path, lineNumber, result.Malformed, options.AllowMalformed)
					}
				}
				continue
			}
			encoded, encodeErr := json.Marshal(event)
			if encodeErr != nil {
				opened.Close()
				return nil, nil, fmt.Errorf("encode universal sort event at %s:%d: %w", file.path, lineNumber, encodeErr)
			}
			record := universalSortRecord{TimestampUnixNano: event.Timestamp.UnixNano(), EventJSON: encoded, FileOrdinal: fileOrdinal, LineNumber: lineNumber}
			records = append(records, record)
			memoryBytes += int64(len(encoded) + 64)
			result.Parsed++
			if result.FirstEvent.IsZero() || event.Timestamp.Before(result.FirstEvent) {
				result.FirstEvent = event.Timestamp
			}
			if result.LastEvent.IsZero() || event.Timestamp.After(result.LastEvent) {
				result.LastEvent = event.Timestamp
			}
			if memoryBytes >= options.SortMemoryBytes {
				if err := flush(); err != nil {
					opened.Close()
					return nil, nil, err
				}
			}
		}
		expanded := remainingExpanded + 1 - limited.N
		remainingExpanded -= min(expanded, remainingExpanded)
		if limited.N <= 0 {
			opened.Close()
			return nil, nil, fmt.Errorf("expanded data exceeds limit of %d bytes", preview.MaxExpandedBytes)
		}
		if err := scanner.Err(); err != nil {
			opened.Close()
			return nil, nil, fmt.Errorf("read %q: %w", file.path, err)
		}
		if gz != nil {
			if err := gz.Close(); err != nil {
				opened.Close()
				return nil, nil, fmt.Errorf("close gzip %q: %w", file.path, err)
			}
		}
		if _, err := io.Copy(io.Discard, physical); err != nil {
			opened.Close()
			return nil, nil, fmt.Errorf("fingerprint %q: %w", file.path, err)
		}
		finalInfo, err := opened.Stat()
		if err != nil || finalInfo.Size() != openedInfo.Size() || !finalInfo.ModTime().Equal(openedInfo.ModTime()) {
			opened.Close()
			return nil, nil, fmt.Errorf("file %q changed while it was being read", file.path)
		}
		if err := opened.Close(); err != nil {
			return nil, nil, fmt.Errorf("close %q: %w", file.path, err)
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
	return a.LineNumber < b.LineNumber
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
	processErr := mergeUniversalChunks(ctx, chunks, func(record universalSortRecord) error {
		var event request.UniversalEvent
		if err := json.Unmarshal(record.EventJSON, &event); err != nil {
			return fmt.Errorf("decode universal sorted event: %w", err)
		}
		if !options.From.IsZero() && event.Timestamp.Before(result.WarmupFrom) {
			return nil
		}
		if !options.To.IsZero() && !event.Timestamp.Before(options.To) {
			return nil
		}
		evaluations, matched, err := ruleEngine.Process(event)
		if err != nil {
			return fmt.Errorf("process sorted universal event: %w", err)
		}
		processed++
		if !options.From.IsZero() && event.Timestamp.Before(options.From) {
			result.Warmup++
			return nil
		}
		result.Published++
		if err := collector.AddUniversal(event, matched); err != nil {
			return err
		}
		for _, evaluation := range evaluations {
			if evaluation.Detection == nil {
				continue
			}
			if err := batch.RecordUniversalDetection(ctx, *evaluation.Detection, event); err != nil {
				return err
			}
			result.Detections++
		}
		if options.Progress != nil && processed%1_000_000 == 0 {
			options.Progress(ImportProgress{Stage: "analyze", Files: result.Files, Lines: result.Lines, Parsed: result.Parsed, Processed: processed, Detections: result.Detections})
		}
		return nil
	})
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
