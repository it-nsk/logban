package history

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/it-nsk/logban/internal/config"
	"github.com/it-nsk/logban/internal/engine"
	"github.com/it-nsk/logban/internal/parser"
	"github.com/it-nsk/logban/internal/request"
)

// UniversalSnapshotOptions describes a complete, explicit set of file inputs
// for a bounded, multi-source replay. Consume receives desired detections only;
// it must stage them and discard its staging output unless Complete is true.
type UniversalSnapshotOptions struct {
	YAMLConfig       config.YAML09Config
	SourceFiles      map[string][]string
	AllowedRoots     []string
	Location         *time.Location
	SyslogYear       int
	MaxFiles         int
	MaxInputBytes    int64
	MaxExpandedBytes int64
	MaxLineBytes     int
	SortMemoryBytes  int64
	MaxSortBytes     int64
	TempDirectory    string
	Consume          func(context.Context, engine.UniversalDetection) error
}

// UniversalSnapshotResult reports whether every declared input was read and
// parsed without error. Incomplete results must never be used for release or
// apply decisions.
type UniversalSnapshotResult struct {
	Complete   bool
	Files      int64
	Lines      int64
	Parsed     int64
	Ignored    int64
	Malformed  int64
	Detections int64
	FirstEvent time.Time
	LastEvent  time.Time
	Inputs     []UniversalSnapshotFile
}

// UniversalSnapshotFile is a content fingerprint for one explicit input file.
type UniversalSnapshotFile struct {
	SourceID string `json:"source_id"`
	Path     string `json:"path"`
	Size     int64  `json:"size"`
	SHA256   string `json:"sha256"`
}

// ReplayUniversalSnapshot analyzes all configured file sources together in a
// single timestamp-sorted stream and one engine instance. It performs no
// actions and fails closed on any missing input or parse/read/engine error.
func ReplayUniversalSnapshot(ctx context.Context, options UniversalSnapshotOptions) (result UniversalSnapshotResult, returnedErr error) {
	defer func() {
		if returnedErr != nil {
			result.Complete = false
		}
	}()
	if options.Consume == nil {
		return result, fmt.Errorf("snapshot consumer is required")
	}
	if len(options.YAMLConfig.Sources) == 0 || len(options.SourceFiles) != len(options.YAMLConfig.Sources) {
		return result, fmt.Errorf("source files must explicitly cover every configured source")
	}
	if options.MaxFiles <= 0 {
		options.MaxFiles = 10000
	}
	if options.MaxInputBytes <= 0 {
		options.MaxInputBytes = 1 << 40
	}
	if options.MaxExpandedBytes <= 0 {
		options.MaxExpandedBytes = 1 << 40
	}
	if options.MaxLineBytes <= 0 {
		options.MaxLineBytes = 4 << 20
	}
	if options.SortMemoryBytes <= 0 {
		options.SortMemoryBytes = 64 << 20
	}
	if options.MaxSortBytes <= 0 {
		options.MaxSortBytes = 10 << 30
	}
	if options.MaxFiles < 1 || options.MaxInputBytes < 1 || options.MaxExpandedBytes < 1 || options.MaxLineBytes < 1 || options.SortMemoryBytes < 1 || options.MaxSortBytes < 1 {
		return result, fmt.Errorf("snapshot limits must be positive")
	}

	sourceIDs := make([]string, 0, len(options.YAMLConfig.Sources))
	for sourceID, source := range options.YAMLConfig.Sources {
		if source.Type != "file" {
			return result, fmt.Errorf("source %q has unsupported snapshot type %q; only file sources are supported", sourceID, source.Type)
		}
		paths, ok := options.SourceFiles[sourceID]
		if !ok || len(paths) == 0 {
			return result, fmt.Errorf("source %q has no explicit input files", sourceID)
		}
		sourceIDs = append(sourceIDs, sourceID)
	}
	for sourceID := range options.SourceFiles {
		if _, ok := options.YAMLConfig.Sources[sourceID]; !ok {
			return result, fmt.Errorf("input manifest contains unknown source %q", sourceID)
		}
	}
	sort.Strings(sourceIDs)

	parsers := make(map[string]*parser.YAML09SourceParser, len(sourceIDs))
	for _, sourceID := range sourceIDs {
		compiled, err := options.YAMLConfig.Sources[sourceID].CompileParser(sourceID)
		if err != nil {
			return result, fmt.Errorf("compile source %q: %w", sourceID, err)
		}
		parsers[sourceID] = compiled
	}
	ruleEngine, err := options.YAMLConfig.BuildUniversalEngine()
	if err != nil {
		return result, fmt.Errorf("initialize universal engine: %w", err)
	}

	files := make([]candidate, 0)
	seenPaths := map[string]string{}
	var inputBytes int64
	for _, sourceID := range sourceIDs {
		paths := append([]string(nil), options.SourceFiles[sourceID]...)
		sort.Strings(paths)
		for _, path := range paths {
			if !filepath.IsAbs(path) {
				return result, fmt.Errorf("source %q input path must be absolute: %q", sourceID, path)
			}
			clean := filepath.Clean(path)
			if previous, exists := seenPaths[clean]; exists {
				return result, fmt.Errorf("input %q is assigned to both %q and %q", clean, previous, sourceID)
			}
			seenPaths[clean] = sourceID
			resolved, err := filepath.EvalSymlinks(clean)
			if err != nil {
				return result, fmt.Errorf("resolve source %q input %q: %w", sourceID, clean, err)
			}
			if resolved != clean {
				return result, fmt.Errorf("source %q input must not traverse symlinks: %q", sourceID, clean)
			}
			if !insideAnyRoot(clean, options.AllowedRoots) {
				return result, fmt.Errorf("source %q input %q is outside allowed roots", sourceID, clean)
			}
			info, err := os.Lstat(clean)
			if err != nil {
				return result, fmt.Errorf("inspect source %q input %q: %w", sourceID, clean, err)
			}
			if !info.Mode().IsRegular() {
				return result, fmt.Errorf("source %q input %q is not a regular file", sourceID, clean)
			}
			if unsupportedArchiveRE.MatchString(clean) {
				return result, fmt.Errorf("source %q input %q uses an unsupported archive format", sourceID, clean)
			}
			inputBytes += info.Size()
			if inputBytes > options.MaxInputBytes {
				return result, fmt.Errorf("snapshot inputs exceed byte limit of %d", options.MaxInputBytes)
			}
			files = append(files, candidate{path: clean, name: filepath.Base(clean), sourceID: sourceID, size: info.Size(), info: info, compressed: strings.HasSuffix(strings.ToLower(clean), ".gz")})
			if len(files) > options.MaxFiles {
				return result, fmt.Errorf("snapshot exceeds file limit of %d", options.MaxFiles)
			}
		}
	}

	tempRoot := options.TempDirectory
	if tempRoot == "" {
		tempRoot = os.TempDir()
	}
	sortDir, err := os.MkdirTemp(tempRoot, ".logban-universal-snapshot-")
	if err != nil {
		return result, fmt.Errorf("create snapshot sort directory: %w", err)
	}
	defer os.RemoveAll(sortDir)
	base := ImportOptions{Location: options.Location, SyslogYear: options.SyslogYear, SortMemoryBytes: options.SortMemoryBytes, MaxSortBytes: options.MaxSortBytes}
	preview := PreviewOptions{MaxLineBytes: options.MaxLineBytes, MaxExpandedBytes: options.MaxExpandedBytes}
	counts := ImportResult{Files: int64(len(files))}
	chunks, manifests, err := buildUniversalSortChunks(ctx, files, nil, parsers, true, preview, base, sortDir, &counts)
	result.Files, result.Lines, result.Parsed, result.Ignored, result.Malformed = counts.Files, counts.Lines, counts.Parsed, counts.Ignored, counts.Malformed
	result.FirstEvent, result.LastEvent = counts.FirstEvent, counts.LastEvent
	if err != nil {
		return result, err
	}
	result.Inputs = make([]UniversalSnapshotFile, 0, len(manifests))
	for index, manifest := range manifests {
		result.Inputs = append(result.Inputs, UniversalSnapshotFile{
			SourceID: files[index].sourceID, Path: manifest.Path, Size: manifest.Size, SHA256: manifest.SHA256,
		})
	}
	var processed int64
	processErr := mergeUniversalChunks(ctx, chunks, func(record universalSortRecord) error {
		processed++
		if err := historicalYield(ctx, processed); err != nil {
			return err
		}
		var event request.UniversalEvent
		if err := json.Unmarshal(record.EventJSON, &event); err != nil {
			return fmt.Errorf("decode sorted snapshot event: %w", err)
		}
		evaluations, _, err := ruleEngine.Process(event)
		if err != nil {
			return fmt.Errorf("process snapshot event from source %q: %w", record.SourceID, err)
		}
		for _, evaluation := range evaluations {
			if evaluation.Detection == nil {
				continue
			}
			if err := options.Consume(ctx, *evaluation.Detection); err != nil {
				return fmt.Errorf("consume desired detection: %w", err)
			}
			result.Detections++
		}
		return nil
	})
	if processErr != nil {
		return result, processErr
	}
	result.Complete = true
	return result, nil
}

func insideAnyRoot(path string, roots []string) bool {
	if len(roots) == 0 {
		return true
	}
	for _, root := range roots {
		absolute, err := filepath.Abs(root)
		if err != nil {
			continue
		}
		relative, err := filepath.Rel(filepath.Clean(absolute), path)
		if err == nil && relative != ".." && !strings.HasPrefix(relative, ".."+string(filepath.Separator)) {
			return true
		}
	}
	return false
}
