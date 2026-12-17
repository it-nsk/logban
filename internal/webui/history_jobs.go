package webui

// This file owns historical imports started from the browser.  It deliberately
// lives in the unprivileged web process: its only filesystem authority is the
// explicit roots and output directory passed at startup.

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/it-nsk/logban/internal/config"
	"github.com/it-nsk/logban/internal/configservice"
	"github.com/it-nsk/logban/internal/history"
)

type HistoryJobRequest struct {
	SourceID            string `json:"source_id"`
	Directory           string `json:"directory"`
	NameRegex           string `json:"name_regex"`
	Order               string `json:"order"`
	Timezone            string `json:"timezone,omitempty"`
	SyslogYear          int    `json:"syslog_year,omitempty"`
	From                string `json:"from,omitempty"`
	To                  string `json:"to,omitempty"`
	AllowMalformed      int64  `json:"allow_malformed,omitempty"`
	Publish             bool   `json:"publish,omitempty"`
	ComparisonRule      string `json:"comparison_rule,omitempty"`
	SnapshotCurrent     bool   `json:"snapshot_current,omitempty"`
	CurrentSnapshotPath string `json:"current_snapshot_path,omitempty"`
	ParentImportID      string `json:"parent_import_id,omitempty"`
}

type HistoryJob struct {
	ID            string                 `json:"id"`
	State         string                 `json:"state"`
	CreatedAt     time.Time              `json:"created_at"`
	StartedAt     *time.Time             `json:"started_at,omitempty"`
	FinishedAt    *time.Time             `json:"finished_at,omitempty"`
	Request       HistoryJobRequest      `json:"request"`
	Progress      history.ImportProgress `json:"progress"`
	Result        *history.ImportResult  `json:"result,omitempty"`
	Error         string                 `json:"error,omitempty"`
	OutputPath    string                 `json:"output_path"`
	LivePublished bool                   `json:"live_published"`
}

// HistoryPreview deliberately exposes only base file names and aggregate
// parser diagnostics; archive contents never cross the browser API.
type HistoryPreviewFile struct {
	Name            string    `json:"name"`
	Size            int64     `json:"size"`
	Compressed      bool      `json:"compressed"`
	Lines           int64     `json:"lines"`
	Parsed          int64     `json:"parsed"`
	Ignored         int64     `json:"ignored"`
	Malformed       int64     `json:"malformed"`
	OutOfOrderLines int64     `json:"out_of_order_lines"`
	FirstEvent      time.Time `json:"first_event,omitempty"`
	LastEvent       time.Time `json:"last_event,omitempty"`
	Error           string    `json:"error,omitempty"`
}
type HistoryPreview struct {
	Files                []HistoryPreviewFile `json:"files"`
	Lines                int64                `json:"lines"`
	Parsed               int64                `json:"parsed"`
	Ignored              int64                `json:"ignored"`
	Malformed            int64                `json:"malformed"`
	Overlapping          int                  `json:"overlapping"`
	ExpandedBytes        int64                `json:"expanded_bytes"`
	FirstEvent           time.Time            `json:"first_event,omitempty"`
	LastEvent            time.Time            `json:"last_event,omitempty"`
	WorkDir              string               `json:"work_dir"`
	OutputDir            string               `json:"output_dir"`
	EstimatedBytes       int64                `json:"estimated_bytes"`
	WorkAvailableBytes   int64                `json:"work_available_bytes"`
	OutputAvailableBytes int64                `json:"output_available_bytes"`
}

// HistoryRewriteStatus tells the UI whether a rule can be recalculated from
// the most recent completed managed archive for its source.
type HistoryRewriteStatus struct {
	Configured bool                                `json:"configured"`
	Reason     string                              `json:"reason,omitempty"`
	Rules      map[string]HistoryRuleRewriteStatus `json:"rules"`
}

type HistoryRuleRewriteStatus struct {
	Ready  bool   `json:"ready"`
	Reason string `json:"reason,omitempty"`
}

type historyJobs struct {
	configPath, outputDir, workDir string
	roots                          []string
	publishAllowed                 bool
	auto                           bool
	nice, ioPriority               int
	mu                             sync.RWMutex
	jobs                           map[string]*HistoryJob
	cancel                         map[string]context.CancelFunc
}

const historyJobsStateFile = "history-jobs.json"

func newHistoryJobs(configPath, outputDir string, roots []string, publish ...bool) (*historyJobs, error) {
	auto := configPath == "" && outputDir != "" && len(roots) == 0
	if configPath == "" && outputDir == "" && len(roots) == 0 {
		return nil, nil
	}
	if !auto && (configPath == "" || outputDir == "" || len(roots) == 0) {
		return nil, fmt.Errorf("managed history requires history config, output directory, and at least one history root")
	}
	if (!auto && !filepath.IsAbs(configPath)) || !filepath.IsAbs(outputDir) {
		return nil, fmt.Errorf("history config, output directory, and roots must be absolute")
	}
	if err := os.MkdirAll(outputDir, 0o700); err != nil {
		return nil, fmt.Errorf("create history output directory: %w", err)
	}
	cleanOutput := filepath.Clean(outputDir)
	resolvedOutput, err := filepath.EvalSymlinks(cleanOutput)
	if err != nil {
		return nil, fmt.Errorf("resolve history output directory: %w", err)
	}
	if resolvedOutput != cleanOutput {
		return nil, fmt.Errorf("history output directory must not traverse symlinks")
	}
	publishAllowed := len(publish) > 0 && publish[0]
	workDir := cleanOutput
	if !filepath.IsAbs(workDir) {
		return nil, fmt.Errorf("history work directory must be absolute")
	}
	if err := os.MkdirAll(workDir, 0o700); err != nil {
		return nil, err
	}
	resolvedWork, err := filepath.EvalSymlinks(workDir)
	if err != nil || resolvedWork != workDir {
		return nil, fmt.Errorf("history work directory must not traverse symlinks: %v", err)
	}
	m := &historyJobs{auto: auto, configPath: configPath, outputDir: cleanOutput, workDir: workDir, roots: append([]string(nil), roots...), publishAllowed: publishAllowed, jobs: map[string]*HistoryJob{}, cancel: map[string]context.CancelFunc{}}
	if err := m.load(); err != nil {
		return nil, err
	}
	return m, nil
}

func (m *historyJobs) statePath() string { return filepath.Join(m.outputDir, historyJobsStateFile) }

func (m *historyJobs) load() error {
	data, err := os.ReadFile(m.statePath())
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("read historical job state: %w", err)
	}
	var jobs []HistoryJob
	if err := json.Unmarshal(data, &jobs); err != nil {
		return fmt.Errorf("decode historical job state: %w", err)
	}
	changed := false
	for i := range jobs {
		job := jobs[i]
		if !validHistoryJobID(job.ID) || expectedHistoryOutputPath(m.outputDir, job.ID) != job.OutputPath || (!m.auto && history.ValidateAllowedDirectory(job.Request.Directory, m.roots) != nil) || (m.auto && (!job.Request.SnapshotCurrent || job.Request.ComparisonRule == "")) {
			continue
		}
		if job.State == "queued" || job.State == "running" {
			now := time.Now().UTC()
			job.State = "interrupted"
			job.Error = "web process restarted; import was not published"
			job.FinishedAt = &now
			changed = true
		}
		m.jobs[job.ID] = &job
	}
	if changed {
		return m.persistLocked()
	}
	return nil
}

func expectedHistoryOutputPath(outputDir, id string) string {
	return filepath.Join(outputDir, "history-"+id+".sqlite")
}

func validHistoryJobID(id string) bool {
	decoded, err := hex.DecodeString(id)
	return err == nil && len(decoded) == 12
}

// persistLocked writes state before the user can observe a state transition.
// Rename makes every completed write atomic; the SQLite result itself remains
// independently atomically published by history.Import.
func (m *historyJobs) persistLocked() error {
	jobs := make([]HistoryJob, 0, len(m.jobs))
	for _, job := range m.jobs {
		jobs = append(jobs, *job)
	}
	data, err := json.Marshal(jobs)
	if err != nil {
		return fmt.Errorf("encode historical job state: %w", err)
	}
	temp, err := os.CreateTemp(m.outputDir, ".history-jobs-")
	if err != nil {
		return fmt.Errorf("create historical job state: %w", err)
	}
	tempName := temp.Name()
	defer os.Remove(tempName)
	if err := temp.Chmod(0o600); err == nil {
		_, err = temp.Write(data)
	}
	if err == nil {
		err = temp.Sync()
	}
	if closeErr := temp.Close(); err == nil {
		err = closeErr
	}
	if err != nil {
		return fmt.Errorf("write historical job state: %w", err)
	}
	if err := os.Rename(tempName, m.statePath()); err != nil {
		return fmt.Errorf("publish historical job state: %w", err)
	}
	if directory, err := os.Open(m.outputDir); err == nil {
		_ = directory.Sync()
		_ = directory.Close()
	}
	return nil
}

func (m *historyJobs) list() []HistoryJob {
	m.mu.RLock()
	defer m.mu.RUnlock()
	result := make([]HistoryJob, 0, len(m.jobs))
	for _, job := range m.jobs {
		result = append(result, *job)
	}
	return result
}

func (m *historyJobs) rewriteConfig(documents []configservice.Document) (config.LegacyConfig, error) {
	if !m.auto {
		return config.LoadLegacy(m.configPath)
	}
	if len(documents) == 0 {
		return config.LegacyConfig{}, fmt.Errorf("saved log sources are unavailable")
	}
	var cfg config.LegacyConfig
	for _, source := range documents[0].Sources {
		if source.Format == config.LogFormatJournal {
			continue
		}
		cfg.LogSources = append(cfg.LogSources, config.LogSourceConfig{
			ID: source.ID, Path: source.Path, Format: source.Format, LogFormat: source.LogFormat,
		})
	}
	return cfg, nil
}

func (m *historyJobs) archiveRoots(directory string) []string {
	if m.auto {
		// In automatic mode this directory comes only from the daemon's saved
		// source, never from a browser supplied archive request.
		return []string{directory}
	}
	return m.roots
}

func (m *historyJobs) rewriteStatus(documents ...configservice.Document) (HistoryRewriteStatus, error) {
	cfg, err := m.rewriteConfig(documents)
	if err != nil {
		return HistoryRewriteStatus{}, err
	}
	status := HistoryRewriteStatus{Configured: true, Rules: make(map[string]HistoryRuleRewriteStatus, len(cfg.Engine.Rules))}
	bySource := make(map[string]HistoryRuleRewriteStatus)
	rules := cfg.Engine.Rules
	if len(documents) != 0 {
		rules = nil
		for _, rule := range documents[0].Rules {
			rules = append(rules, config.RuleConfig{ID: rule.ID, LogSource: rule.LogSource})
		}
	}
	for _, rule := range rules {
		availability, ok := bySource[rule.LogSource]
		if !ok {
			_, err := m.ruleArchiveRequest(cfg, rule.LogSource)
			availability.Ready = err == nil
			if err != nil {
				availability.Reason = err.Error()
			}
			bySource[rule.LogSource] = availability
		}
		status.Rules[rule.ID] = availability
	}
	return status, nil
}

func (m *historyJobs) rewriteStatusYAML(cfg config.Config) HistoryRewriteStatus {
	status := HistoryRewriteStatus{Configured: true, Rules: make(map[string]HistoryRuleRewriteStatus, len(cfg.Rules))}
	bySource := make(map[string]HistoryRuleRewriteStatus)
	for ruleID, rule := range cfg.Rules {
		sourceID, _, ok := strings.Cut(rule.Event, ".")
		if !ok {
			status.Rules[ruleID] = HistoryRuleRewriteStatus{Reason: "Правило не связано с источником YAML."}
			continue
		}
		availability, exists := bySource[sourceID]
		if !exists {
			_, err := m.ruleArchiveRequestYAML(cfg, sourceID)
			availability.Ready = err == nil
			if err != nil {
				availability.Reason = err.Error()
			}
			bySource[sourceID] = availability
		}
		status.Rules[ruleID] = availability
	}
	return status
}

func (m *historyJobs) ruleArchiveRequestYAML(cfg config.Config, sourceID string) (HistoryJobRequest, error) {
	source, ok := cfg.Sources[sourceID]
	if !ok || source.Type != "file" || source.Path == "" {
		return HistoryJobRequest{}, fmt.Errorf("Для источника %q доступен пересчёт только из файлового источника.", sourceID)
	}
	directory := filepath.Dir(source.Path)
	if err := history.ValidateAllowedDirectory(directory, m.archiveRoots(directory)); err != nil {
		return HistoryJobRequest{}, fmt.Errorf("Каталог архивов источника %q недоступен: %w", sourceID, err)
	}
	if err := checkHistoryInput(source.Path); err != nil {
		return HistoryJobRequest{}, fmt.Errorf("Не удалось открыть текущий лог источника %q: %w", sourceID, err)
	}
	pattern := regexp.MustCompile("^" + regexp.QuoteMeta(filepath.Base(source.Path)) + `\.[0-9]+(\.gz)?$`)
	entries, err := os.ReadDir(directory)
	if err != nil {
		return HistoryJobRequest{}, fmt.Errorf("Не удалось прочитать каталог архивов: %w", err)
	}
	found := false
	for _, entry := range entries {
		if pattern.MatchString(entry.Name()) {
			if err := checkHistoryInput(filepath.Join(directory, entry.Name())); err != nil {
				return HistoryJobRequest{}, fmt.Errorf("Архив %q недоступен: %w", entry.Name(), err)
			}
			found = true
		}
	}
	if !found {
		return HistoryJobRequest{}, fmt.Errorf("Для источника %q не найдены архивные ротации.", sourceID)
	}
	return HistoryJobRequest{SourceID: sourceID, Directory: directory, NameRegex: pattern.String(), SnapshotCurrent: true, CurrentSnapshotPath: source.Path}, nil
}

func (m *historyJobs) rewriteRuleYAML(ruleID string, cfg config.Config) (HistoryJob, error) {
	rule, ok := cfg.Rules[ruleID]
	if !ok {
		return HistoryJob{}, fmt.Errorf("Правило %q отсутствует в YAML.", ruleID)
	}
	sourceID, _, ok := strings.Cut(rule.Event, ".")
	if !ok {
		return HistoryJob{}, fmt.Errorf("Правило %q не связано с источником YAML.", ruleID)
	}
	request, err := m.ruleArchiveRequestYAML(cfg, sourceID)
	if err != nil {
		return HistoryJob{}, err
	}
	request.ComparisonRule = ruleID
	cfg.Rules = map[string]config.YAMLRule{ruleID: rule}
	return m.startYAML(request, cfg)
}
func (m *historyJobs) get(id string) (HistoryJob, bool) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	job, ok := m.jobs[id]
	if !ok {
		return HistoryJob{}, false
	}
	return *job, true
}

func (m *historyJobs) start(request HistoryJobRequest, configuration ...config.LegacyConfig) (HistoryJob, error) {
	return m.startJob(request, configuration, nil)
}

func (m *historyJobs) startYAML(request HistoryJobRequest, configuration config.Config) (HistoryJob, error) {
	return m.startJob(request, nil, &configuration)
}

func (m *historyJobs) startJob(request HistoryJobRequest, configuration []config.LegacyConfig, yamlConfiguration *config.Config) (HistoryJob, error) {
	if request.SourceID == "" || request.Directory == "" || request.NameRegex == "" {
		return HistoryJob{}, fmt.Errorf("source_id, directory, and name_regex are required")
	}
	if request.Order == "" {
		request.Order = history.OrderNatural
	}
	if request.From == "" != (request.To == "") {
		return HistoryJob{}, fmt.Errorf("from and to must be supplied together")
	}
	if request.AllowMalformed < 0 {
		return HistoryJob{}, fmt.Errorf("allow_malformed must not be negative")
	}
	if request.Publish {
		return HistoryJob{}, fmt.Errorf("publish is a separate explicit action after import")
	}
	if m.auto && yamlConfiguration == nil && (len(configuration) != 1 || request.ComparisonRule == "" || !request.SnapshotCurrent) {
		return HistoryJob{}, fmt.Errorf("use the rule recalculation endpoint for automatic history")
	}
	if m.auto && yamlConfiguration != nil && (request.ComparisonRule == "" || !request.SnapshotCurrent || request.CurrentSnapshotPath == "") {
		return HistoryJob{}, fmt.Errorf("YAML automatic history requires a rule and bounded current-log snapshot")
	}
	if err := history.ValidateAllowedDirectory(request.Directory, m.archiveRoots(request.Directory)); err != nil {
		return HistoryJob{}, err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, existing := range m.jobs {
		if existing.State == "queued" || existing.State == "running" {
			return HistoryJob{}, fmt.Errorf("a historical job is already active")
		}
	}
	bytes := make([]byte, 12)
	if _, err := rand.Read(bytes); err != nil {
		return HistoryJob{}, err
	}
	id := hex.EncodeToString(bytes)
	now := time.Now().UTC()
	job := &HistoryJob{ID: id, State: "queued", CreatedAt: now, Request: request, OutputPath: expectedHistoryOutputPath(m.outputDir, id)}
	m.jobs[id] = job
	if err := m.persistLocked(); err != nil {
		delete(m.jobs, id)
		return HistoryJob{}, err
	}
	ctx, cancel := context.WithCancel(context.Background())
	m.cancel[id] = cancel
	go m.run(ctx, id, configuration, yamlConfiguration)
	return *job, nil
}

func (m *historyJobs) rewriteRule(ruleID string, documents ...configservice.Document) (HistoryJob, error) {
	if ruleID == "" {
		return HistoryJob{}, fmt.Errorf("rule ID is required")
	}
	cfg, err := m.rewriteConfig(documents)
	if err != nil {
		return HistoryJob{}, err
	}
	if len(documents) != 0 {
		doc := documents[0]
		for _, rule := range doc.Rules {
			if rule.ID != ruleID {
				continue
			}
			window, err := time.ParseDuration(rule.Window)
			if err != nil {
				return HistoryJob{}, err
			}
			request, err := m.ruleArchiveRequest(cfg, rule.LogSource)
			if err != nil {
				return HistoryJob{}, err
			}
			request.ComparisonRule = ruleID
			selected := config.RuleConfig{
				ID: rule.ID, Enabled: rule.Enabled, ExplicitlyDisabled: !rule.Enabled,
				Type: rule.Type, LogSource: rule.LogSource, PathRegex: rule.PathRegex,
				QueryRegex: rule.QueryRegex, Statuses: rule.Statuses, Methods: rule.Methods,
				UniqueBy: rule.UniqueBy, Window: window, Threshold: rule.Threshold,
				GroupBy: rule.GroupBy, IgnoreIPs: rule.IgnoreIPs,
			}
			cfg.Engine = config.EngineConfig{Rules: []config.RuleConfig{selected}, IgnoreIPs: doc.IgnoreIPs}
			return m.start(request, cfg)
		}
		return HistoryJob{}, fmt.Errorf("Правило %q отсутствует в сохранённой конфигурации.", ruleID)
	}
	var sourceID string
	for _, rule := range cfg.Engine.Rules {
		if rule.ID == ruleID {
			sourceID = rule.LogSource
			break
		}
	}
	if sourceID == "" {
		return HistoryJob{}, fmt.Errorf("configured rule %q not found", ruleID)
	}
	request, err := m.ruleArchiveRequest(cfg, sourceID)
	if err != nil {
		return HistoryJob{}, err
	}
	request.ComparisonRule = ruleID
	return m.start(request)
}

func (m *historyJobs) ruleArchiveRequest(cfg config.LegacyConfig, sourceID string) (HistoryJobRequest, error) {
	for _, source := range cfg.LogSources {
		if source.ID != sourceID {
			continue
		}
		if source.Format == config.LogFormatJournal {
			return HistoryJobRequest{}, fmt.Errorf("Для journald доступно только наблюдение в реальном времени")
		}
		directory := filepath.Dir(source.Path)
		if err := history.ValidateAllowedDirectory(directory, m.archiveRoots(directory)); err != nil {
			return HistoryJobRequest{}, fmt.Errorf("Каталог архивов источника %q недоступен: %w", sourceID, err)
		}
		pattern := regexp.MustCompile("^" + regexp.QuoteMeta(filepath.Base(source.Path)) + `\.[0-9]+(\.gz)?$`)
		entries, err := os.ReadDir(directory)
		if err != nil {
			return HistoryJobRequest{}, fmt.Errorf("Не удалось прочитать каталог архивов: %w", err)
		}
		found := false
		for _, entry := range entries {
			if pattern.MatchString(entry.Name()) {
				if err := checkHistoryInput(filepath.Join(directory, entry.Name())); err != nil {
					return HistoryJobRequest{}, fmt.Errorf("Архив %q недоступен: %w", entry.Name(), err)
				}
				found = true
			}
		}
		if !found {
			return HistoryJobRequest{}, fmt.Errorf("Для источника %q не найдены архивные ротации.", sourceID)
		}
		if err := checkHistoryInput(source.Path); err != nil {
			return HistoryJobRequest{}, fmt.Errorf("Не удалось открыть текущий лог для снимка: %w", err)
		}
		return HistoryJobRequest{SourceID: sourceID, Directory: directory, NameRegex: pattern.String(), SnapshotCurrent: true}, nil
	}
	return HistoryJobRequest{}, fmt.Errorf("Источник %q отсутствует в конфигурации.", sourceID)
}

func checkHistoryInput(filename string) error {
	file, err := os.OpenFile(filename, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return err
	}
	defer file.Close()
	info, err := file.Stat()
	if err != nil {
		return err
	}
	if !info.Mode().IsRegular() {
		return fmt.Errorf("ожидался обычный файл")
	}
	return nil
}

func (m *historyJobs) preview(ctx context.Context, request HistoryJobRequest) (HistoryPreview, error) {
	if m.auto {
		return HistoryPreview{}, fmt.Errorf("automatic history accepts only configured rule sources")
	}
	cfg, err := config.LoadLegacy(m.configPath)
	if err != nil {
		return HistoryPreview{}, err
	}
	return m.previewConfig(ctx, request, cfg)
}

func (m *historyJobs) previewConfig(ctx context.Context, request HistoryJobRequest, cfg config.LegacyConfig) (HistoryPreview, error) {
	if request.SourceID == "" || request.Directory == "" || request.NameRegex == "" {
		return HistoryPreview{}, fmt.Errorf("source_id, directory, and name_regex are required")
	}
	if request.Order == "" {
		request.Order = history.OrderNatural
	}
	if err := history.ValidateAllowedDirectory(request.Directory, m.archiveRoots(request.Directory)); err != nil {
		return HistoryPreview{}, err
	}
	var err error
	var source *config.LogSourceConfig
	for i := range cfg.LogSources {
		if cfg.LogSources[i].ID == request.SourceID {
			source = &cfg.LogSources[i]
			break
		}
	}
	if source == nil {
		return HistoryPreview{}, fmt.Errorf("configured log source %q not found", request.SourceID)
	}
	var location *time.Location
	if request.Timezone != "" {
		location, err = time.LoadLocation(request.Timezone)
		if err != nil {
			return HistoryPreview{}, fmt.Errorf("load timezone: %w", err)
		}
	}
	report, err := history.Preview(ctx, history.PreviewOptions{Directory: request.Directory, AllowedRoots: m.archiveRoots(request.Directory), NameRegex: request.NameRegex, Format: source.Format, LogFormat: source.LogFormat, Order: request.Order, Location: location, SyslogYear: request.SyslogYear, MaxFiles: history.DefaultMaxHistoryFiles, MaxInputBytes: history.DefaultMaxHistoryInputBytes, MaxExpandedBytes: history.DefaultMaxHistoryExpandedBytes, MaxLineBytes: history.DefaultMaxHistoryLineBytes})
	if err != nil {
		return HistoryPreview{}, err
	}
	estimate := report.ExpandedBytes * 4
	if estimate < 256<<20 {
		estimate = 256 << 20
	}
	result := HistoryPreview{Lines: report.Lines, Parsed: report.Parsed, Ignored: report.Ignored, Malformed: report.Malformed, Overlapping: report.Overlapping, ExpandedBytes: report.ExpandedBytes, WorkDir: m.workDir, OutputDir: m.outputDir, EstimatedBytes: estimate, Files: make([]HistoryPreviewFile, 0, len(report.Files))}
	var workStat, outputStat syscall.Statfs_t
	if err := syscall.Statfs(m.workDir, &workStat); err != nil {
		return HistoryPreview{}, err
	}
	if err := syscall.Statfs(m.outputDir, &outputStat); err != nil {
		return HistoryPreview{}, err
	}
	result.WorkAvailableBytes = int64(workStat.Bavail) * int64(workStat.Bsize)
	result.OutputAvailableBytes = int64(outputStat.Bavail) * int64(outputStat.Bsize)
	for _, file := range report.Files {
		item := HistoryPreviewFile{Name: path.Base(file.Path), Size: file.Size, Compressed: file.Compressed, Lines: file.Lines, Parsed: file.Parsed, Ignored: file.Ignored, Malformed: file.Malformed, OutOfOrderLines: file.OutOfOrderLines, FirstEvent: file.FirstEvent, LastEvent: file.LastEvent}
		if file.Err != nil {
			item.Error = file.Err.Error()
		}
		result.Files = append(result.Files, item)
		if !file.FirstEvent.IsZero() && (result.FirstEvent.IsZero() || file.FirstEvent.Before(result.FirstEvent)) {
			result.FirstEvent = file.FirstEvent
		}
		if !file.LastEvent.IsZero() && (result.LastEvent.IsZero() || file.LastEvent.After(result.LastEvent)) {
			result.LastEvent = file.LastEvent
		}
	}
	return result, nil
}
func (m *historyJobs) stop(id string) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	cancel, ok := m.cancel[id]
	if ok {
		cancel()
		_ = m.persistLocked()
	}
	return ok
}
func (m *historyJobs) publish(ctx context.Context, id string) (HistoryJob, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if !m.publishAllowed {
		return HistoryJob{}, fmt.Errorf("historical live publication is disabled by the web service")
	}
	job := m.jobs[id]
	if job == nil || job.State != "published" || job.Result == nil {
		return HistoryJob{}, fmt.Errorf("completed historical result not found")
	}
	if job.Request.ComparisonRule != "" {
		return HistoryJob{}, fmt.Errorf("comparison results cannot be published to the live database")
	}
	if job.LivePublished {
		return *job, nil
	}
	cfg, err := loadHistoryYAMLConfig(m.configPath)
	if err != nil {
		return HistoryJob{}, err
	}
	if _, err := history.PublishToDatabase(ctx, job.OutputPath, cfg.System.Database, job.Result.ImportID); err != nil {
		return HistoryJob{}, err
	}
	job.LivePublished = true
	if err := m.persistLocked(); err != nil {
		return HistoryJob{}, err
	}
	return *job, nil
}

func (m *historyJobs) publishResult(ctx context.Context, name, importID string) (history.PublishResult, error) {
	if !m.publishAllowed {
		return history.PublishResult{}, fmt.Errorf("historical live publication is disabled by the web service")
	}
	if name == "" || filepath.Base(name) != name || filepath.Ext(name) != ".sqlite" || importID == "" {
		return history.PublishResult{}, fmt.Errorf("result filename and import ID are required")
	}
	resultPath := filepath.Join(m.outputDir, name)
	info, err := os.Lstat(resultPath)
	if err != nil {
		return history.PublishResult{}, err
	}
	if !info.Mode().IsRegular() {
		return history.PublishResult{}, fmt.Errorf("result must be a regular SQLite file")
	}
	cfg, err := loadHistoryYAMLConfig(m.configPath)
	if err != nil {
		return history.PublishResult{}, err
	}
	return history.PublishToDatabase(ctx, resultPath, cfg.System.Database, importID)
}

func (m *historyJobs) runYAML(ctx context.Context, id string, request HistoryJobRequest, output string, cfg config.Config) {
	err := applyHistoryPriority(m.nice, m.ioPriority)
	var location *time.Location
	if err == nil && request.Timezone != "" {
		location, err = time.LoadLocation(request.Timezone)
	}
	var result history.ImportResult
	if err == nil {
		lastProgressSave := time.Time{}
		result, err = history.Import(ctx, history.ImportOptions{YAMLConfig: cfg, ReplayOptions: history.ReplayOptions{
			SourceID: request.SourceID, Directory: request.Directory, OutputPath: output, AllowedRoots: m.archiveRoots(request.Directory),
			NameRegex: request.NameRegex, Order: request.Order, Location: location, SyslogYear: request.SyslogYear,
			MaxFiles: history.DefaultMaxHistoryFiles, MaxInputBytes: history.DefaultMaxHistoryInputBytes, MaxExpandedBytes: history.DefaultMaxHistoryExpandedBytes, MaxLineBytes: history.DefaultMaxHistoryLineBytes,
			SortMemoryBytes: history.DefaultHistorySortMemoryBytes, MaxSortBytes: history.DefaultMaxHistorySortBytes, TempDirectory: m.workDir,
			AllowMalformed: request.AllowMalformed, CurrentSnapshotPath: request.CurrentSnapshotPath,
			Progress: func(progress history.ImportProgress) {
				m.mu.Lock()
				defer m.mu.Unlock()
				if current := m.jobs[id]; current != nil {
					current.Progress = progress
					if time.Since(lastProgressSave) >= time.Second {
						lastProgressSave = time.Now()
						if persistErr := m.persistLocked(); persistErr != nil {
							if cancel := m.cancel[id]; cancel != nil {
								cancel()
							}
						}
					}
				}
			},
		}})
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	job := m.jobs[id]
	if job == nil {
		return
	}
	finished := time.Now().UTC()
	job.FinishedAt = &finished
	delete(m.cancel, id)
	if err != nil {
		if ctx.Err() != nil {
			job.State = "cancelled"
			job.Error = "cancelled"
		} else {
			job.State = "failed"
			job.Error = err.Error()
		}
		_ = m.persistLocked()
		return
	}
	job.State = "published"
	job.Result = &result
	job.LivePublished = false
	replaced := make(map[string]*HistoryJob)
	for oldID, old := range m.jobs {
		if oldID != id && old.State == "published" && old.Request.SourceID == request.SourceID && old.Request.ComparisonRule == request.ComparisonRule {
			replaced[oldID] = old
			delete(m.jobs, oldID)
		}
	}
	if err := m.persistLocked(); err != nil {
		for oldID, old := range replaced {
			m.jobs[oldID] = old
		}
		job.State, job.Error, job.Result = "failed", err.Error(), nil
		return
	}
	for _, old := range replaced {
		_ = os.Remove(old.OutputPath)
	}
}

func (m *historyJobs) run(ctx context.Context, id string, configuration []config.LegacyConfig, yamlConfiguration *config.Config) {
	m.mu.Lock()
	job := m.jobs[id]
	now := time.Now().UTC()
	job.State = "running"
	job.StartedAt = &now
	request := job.Request
	output := job.OutputPath
	if err := m.persistLocked(); err != nil {
		job.State = "failed"
		job.Error = err.Error()
		finished := time.Now().UTC()
		job.FinishedAt = &finished
		cancel := m.cancel[id]
		m.mu.Unlock()
		if cancel != nil {
			cancel()
		}
		return
	}
	m.mu.Unlock()
	if yamlConfiguration != nil {
		m.runYAML(ctx, id, request, output, *yamlConfiguration)
		return
	}
	err := applyHistoryPriority(m.nice, m.ioPriority)
	var cfg config.LegacyConfig
	if len(configuration) != 0 {
		cfg = configuration[0]
	} else if err == nil {
		cfg, err = config.LoadLegacy(m.configPath)
	}
	var snapshotPath string
	if err == nil && request.SnapshotCurrent && request.ComparisonRule != "" {
		var currentRequest HistoryJobRequest
		currentRequest, err = m.ruleArchiveRequest(cfg, request.SourceID)
		for _, source := range cfg.LogSources {
			if source.ID == request.SourceID {
				snapshotPath = source.Path
				if err == nil && (currentRequest.Directory != request.Directory || currentRequest.NameRegex != request.NameRegex) {
					err = fmt.Errorf("путь источника изменился после запуска пересчёта")
				}
			}
		}
	}
	var location *time.Location
	if err == nil && request.Timezone != "" {
		location, err = time.LoadLocation(request.Timezone)
	}
	var from, to time.Time
	if err == nil && request.From != "" {
		from, err = time.Parse(time.RFC3339, request.From)
		if err == nil {
			to, err = time.Parse(time.RFC3339, request.To)
		}
		if err == nil && !from.Before(to) {
			err = fmt.Errorf("from must be before to")
		}
	}
	var result history.ImportResult
	if err == nil {
		if request.ComparisonRule != "" {
			selected := cfg.Engine.Rules[:0]
			for _, rule := range cfg.Engine.Rules {
				if rule.ID == request.ComparisonRule && rule.LogSource == request.SourceID {
					selected = append(selected, rule)
				}
			}
			if len(selected) != 1 {
				err = fmt.Errorf("comparison rule %q is unavailable for source %q", request.ComparisonRule, request.SourceID)
			} else {
				cfg.Engine.Rules = selected
			}
		}
	}
	if err == nil {
		preview, previewErr := m.previewConfig(ctx, request, cfg)
		if previewErr != nil {
			err = previewErr
		}
		if err == nil {
			for _, file := range preview.Files {
				if file.Error != "" {
					err = fmt.Errorf("Не удалось прочитать архив %q: %s", file.Name, file.Error)
					break
				}
			}
		}
		if err == nil {
			maxSortBytes := min(preview.EstimatedBytes, int64(history.DefaultMaxHistorySortBytes))
			preflightBytes := maxSortBytes
			if snapshotPath != "" {
				// The bounded live snapshot can add data beyond the archive preview.
				maxSortBytes = history.DefaultMaxHistorySortBytes
				preflightBytes = min(preview.EstimatedBytes, maxSortBytes)
			}
			lastProgressSave := time.Time{}
			result, err = history.ImportLegacy(ctx, history.LegacyImportOptions{Config: cfg, ReplayOptions: history.ReplayOptions{CurrentSnapshotPath: snapshotPath, CountMalformedOnly: snapshotPath != "", SourceID: request.SourceID, Directory: request.Directory, AllowedRoots: m.archiveRoots(request.Directory), NameRegex: request.NameRegex, OutputPath: output, Order: request.Order, Location: location, SyslogYear: request.SyslogYear, MaxFiles: history.DefaultMaxHistoryFiles, MaxInputBytes: history.DefaultMaxHistoryInputBytes, MaxExpandedBytes: history.DefaultMaxHistoryExpandedBytes, MaxLineBytes: history.DefaultMaxHistoryLineBytes, SortMemoryBytes: history.DefaultHistorySortMemoryBytes, MaxSortBytes: maxSortBytes, PreflightBytes: preflightBytes, TempDirectory: m.workDir, AllowMalformed: request.AllowMalformed, From: from, To: to, ComparisonRule: request.ComparisonRule, Progress: func(progress history.ImportProgress) {
				m.mu.Lock()
				if current := m.jobs[id]; current != nil {
					progress.TotalLines = preview.Lines
					current.Progress = progress
					if time.Since(lastProgressSave) >= time.Second {
						lastProgressSave = time.Now()
						if err := m.persistLocked(); err != nil {
							if cancel := m.cancel[id]; cancel != nil {
								cancel()
							}
						}
					}
				}
				m.mu.Unlock()
			}}})
		}
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	job = m.jobs[id]
	finished := time.Now().UTC()
	job.FinishedAt = &finished
	delete(m.cancel, id)
	if err != nil {
		if ctx.Err() != nil {
			job.State = "cancelled"
			job.Error = "cancelled"
		} else {
			job.State = "failed"
			job.Error = err.Error()
		}
		_ = m.persistLocked()
		return
	}
	job.State = "published"
	job.Result = &result
	job.LivePublished = false
	replaced := make(map[string]*HistoryJob)
	if request.ComparisonRule != "" {
		for oldID, old := range m.jobs {
			if oldID != id && old.State == "published" && old.Request.SourceID == request.SourceID && old.Request.ComparisonRule == request.ComparisonRule {
				replaced[oldID] = old
				delete(m.jobs, oldID)
			}
		}
	}
	if err := m.persistLocked(); err != nil {
		for oldID, old := range replaced {
			m.jobs[oldID] = old
		}
		job.State, job.Error, job.Result = "failed", err.Error(), nil
		return
	}
	for _, old := range replaced {
		_ = os.Remove(old.OutputPath)
	}
}

func loadHistoryYAMLConfig(path string) (config.Config, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return config.Config{}, err
	}
	return config.Decode(bytes.NewReader(data))
}
