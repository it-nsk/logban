package webui

import (
	"context"
	"encoding/json"
	"github.com/it-nsk/logban/internal/configservice"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/it-nsk/logban/internal/config"
	"github.com/it-nsk/logban/internal/history"
	requestmodel "github.com/it-nsk/logban/internal/request"
	"github.com/it-nsk/logban/internal/webauth"
)

func TestManagedHistoryRequiresCompleteBoundary(t *testing.T) {
	if _, err := newHistoryJobs("/tmp/config.json", "", []string{"/tmp"}); err == nil {
		t.Fatal("incomplete managed-history boundary accepted")
	}
}

func TestAutomaticYAMLHistoryReplaysArchivesAndBoundedCurrentLog(t *testing.T) {
	root := t.TempDir()
	logs := filepath.Join(root, "logs")
	output := filepath.Join(root, "results")
	if err := os.Mkdir(logs, 0o700); err != nil {
		t.Fatal(err)
	}
	active := filepath.Join(logs, "access.log")
	line1 := "2024-01-01T00:00:01Z 192.0.2.7 /hit\n"
	line2 := "2024-01-01T00:00:02Z 192.0.2.7 /hit\n"
	if err := os.WriteFile(filepath.Join(logs, "access.log.1"), []byte(line1), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(active, []byte(line2), 0o600); err != nil {
		t.Fatal(err)
	}
	m, err := newHistoryJobs("", output, nil)
	if err != nil {
		t.Fatal(err)
	}
	cfg := config.YAML09Config{
		System: config.YAML09System{Database: filepath.Join(root, "live.sqlite"), Whitelist: []string{}},
		Sources: map[string]config.YAML09Source{"web": {Type: "file", Path: active, Events: map[string]config.YAML09Event{
			"access": {Match: `^(?P<timestamp>\S+) (?P<ip>\S+) (?P<path>\S+)$`, Parse: config.YAML09Parse{Timestamp: config.YAML09Timestamp{Type: "datetime", Format: time.RFC3339}, IP: "ip", Fields: map[string]requestmodel.FieldType{"path": requestmodel.FieldString}}},
		}}},
		Rules:   map[string]config.YAML09Rule{"detect": {Event: "web.access", Conditions: []config.YAML09Condition{{Field: "path", Operator: "equals", Value: "/hit"}}, Window: time.Minute, Threshold: 2, GroupBy: []string{"ip"}, Action: "observe"}},
		Actions: map[string]config.YAML09Action{"observe": {Type: "void", DedupeFor: time.Minute}},
	}
	job, err := m.rewriteRuleYAML("detect", cfg)
	if err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		current, ok := m.get(job.ID)
		if ok && current.State != "queued" && current.State != "running" {
			if current.State != "published" || current.Result == nil {
				t.Fatalf("YAML history job = %+v", current)
			}
			if current.Result.Files != 2 || current.Result.Parsed != 2 || current.Result.Detections != 1 {
				t.Fatalf("YAML history result = %+v", current.Result)
			}
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatal("YAML history job did not finish")
}

func TestManagedHistoryMarksUnfinishedJobInterruptedOnRestart(t *testing.T) {
	root := t.TempDir()
	logs := filepath.Join(root, "logs")
	output := filepath.Join(root, "output")
	if err := os.Mkdir(logs, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(output, 0o700); err != nil {
		t.Fatal(err)
	}
	id := "0123456789abcdef01234567"
	jobs := []HistoryJob{{ID: id, State: "running", CreatedAt: time.Now().UTC(), Request: HistoryJobRequest{SourceID: "default", Directory: logs, NameRegex: `^access\.log$`}, OutputPath: expectedHistoryOutputPath(output, id)}}
	encoded, err := json.Marshal(jobs)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(output, historyJobsStateFile), encoded, 0o600); err != nil {
		t.Fatal(err)
	}
	m, err := newHistoryJobs(filepath.Join(root, "config.json"), output, []string{root})
	if err != nil {
		t.Fatal(err)
	}
	loaded, ok := m.get(id)
	if !ok || loaded.State != "interrupted" || loaded.FinishedAt == nil {
		t.Fatalf("restored job = %#v, exists=%t", loaded, ok)
	}
	persisted, err := os.ReadFile(filepath.Join(output, historyJobsStateFile))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(persisted), `"interrupted"`) {
		t.Fatalf("state was not persisted: %s", persisted)
	}
}

func TestManagedHistoryPreviewOnlyReturnsBaseNames(t *testing.T) {
	root := t.TempDir()
	logs := filepath.Join(root, "logs")
	if err := os.Mkdir(logs, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(logs, "access.log"), []byte(`192.0.2.1 - - [01/Jan/2026:00:00:00 +0000] "GET / HTTP/1.1" 200 1 "-" "test"`+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	configPath := filepath.Join(root, "config.json")
	if err := os.WriteFile(configPath, []byte(`{"log_file":"`+filepath.Join(root, "live.log")+`","database_path":"`+filepath.Join(root, "live.sqlite")+`"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	m, err := newHistoryJobs(configPath, filepath.Join(root, "output"), []string{root})
	if err != nil {
		t.Fatal(err)
	}
	preview, err := m.preview(context.Background(), HistoryJobRequest{SourceID: "default", Directory: logs, NameRegex: `^access\.log$`})
	if err != nil {
		t.Fatal(err)
	}
	if len(preview.Files) != 1 || preview.Files[0].Name != "access.log" || preview.Files[0].Parsed != 1 {
		t.Fatalf("preview = %#v", preview)
	}
}

func TestManagedHistoryRejectsDirectoryOutsideRootsBeforeQueueing(t *testing.T) {
	root := t.TempDir()
	output := filepath.Join(root, "output")
	m, err := newHistoryJobs(filepath.Join(root, "config.json"), output, []string{root})
	if err != nil {
		t.Fatal(err)
	}
	_, err = m.start(HistoryJobRequest{SourceID: "web", Directory: filepath.Dir(root), NameRegex: `^access\\.log$`})
	if err == nil || !strings.Contains(err.Error(), "outside") {
		t.Fatalf("outside directory error = %v", err)
	}
	if jobs := m.list(); len(jobs) != 0 {
		t.Fatalf("unexpected queued jobs: %#v", jobs)
	}
}

func TestManagedHistoryRejectsImplicitPublish(t *testing.T) {
	root := t.TempDir()
	m, err := newHistoryJobs(filepath.Join(root, "config.json"), filepath.Join(root, "output"), []string{root}, true)
	if err != nil {
		t.Fatal(err)
	}
	_, err = m.start(HistoryJobRequest{SourceID: "web", Directory: root, NameRegex: "^access\\.log$", Publish: true})
	if err == nil || !strings.Contains(err.Error(), "separate explicit action") {
		t.Fatalf("implicit publish: %v", err)
	}
	if len(m.list()) != 0 {
		t.Fatal("implicit publish queued a job")
	}
}

func TestComparisonResultCannotPublish(t *testing.T) {
	root := t.TempDir()
	m, err := newHistoryJobs(filepath.Join(root, "config.json"), filepath.Join(root, "output"), []string{root}, true)
	if err != nil {
		t.Fatal(err)
	}
	id := "0123456789abcdef01234567"
	m.jobs[id] = &HistoryJob{ID: id, State: "published", Request: HistoryJobRequest{ComparisonRule: "login"}, Result: &history.ImportResult{ImportID: "isolated"}}
	if _, err := m.publish(context.Background(), id); err == nil || !strings.Contains(err.Error(), "comparison results cannot be published") {
		t.Fatalf("publish comparison: %v", err)
	}
}

func TestManagedHistoryImportAndRuleComparison(t *testing.T) {
	root := t.TempDir()
	logs := filepath.Join(root, "logs")
	if err := os.Mkdir(logs, 0o700); err != nil {
		t.Fatal(err)
	}
	line := `192.0.2.1 - - [01/Jan/2024:00:00:05 +0000] "GET /login HTTP/1.1" 200 1 "-" "test"` + "\n"
	if err := os.WriteFile(filepath.Join(logs, "access.log"), []byte(line+line), 0o600); err != nil {
		t.Fatal(err)
	}
	configPath := filepath.Join(root, "config.json")
	document := `{"log_sources":{"web":"` + filepath.Join(root, "live.log") + `"},"database_path":"` + filepath.Join(root, "live.sqlite") + `","engine":{"rules":[{"id":"login","log_source":"web","path_regex":"^/login$","window":"10s","threshold":2,"group_by":"ip"}]}}`
	if err := os.WriteFile(configPath, []byte(document), 0o600); err != nil {
		t.Fatal(err)
	}
	m, err := newHistoryJobs(configPath, filepath.Join(root, "results"), []string{root}, true)
	if err != nil {
		t.Fatal(err)
	}
	m.nice, m.ioPriority = 10, 7
	request := HistoryJobRequest{SourceID: "web", Directory: logs, NameRegex: `^access\.log$`, AllowMalformed: 0}
	preview, err := m.preview(context.Background(), request)
	if err != nil || preview.Parsed != 2 || preview.EstimatedBytes == 0 {
		t.Fatalf("preview: %+v %v", preview, err)
	}
	job, err := m.start(request)
	if err != nil {
		t.Fatal(err)
	}
	waitDone := func(id string) HistoryJob {
		t.Helper()
		deadline := time.Now().Add(10 * time.Second)
		for time.Now().Before(deadline) {
			current, _ := m.get(id)
			if current.State != "queued" && current.State != "running" {
				return current
			}
			time.Sleep(20 * time.Millisecond)
		}
		t.Fatal("historical job timed out")
		return HistoryJob{}
	}
	first := waitDone(job.ID)
	if first.State != "published" || first.Result == nil || first.Result.Detections != 1 || first.LivePublished {
		t.Fatalf("import: %+v", first)
	}
	server := &Server{history: m}
	requestHTTP := httptest.NewRequest("GET", "/api/history/results/"+filepath.Base(first.OutputPath)+"/detections", nil)
	requestHTTP.SetPathValue("name", filepath.Base(first.OutputPath))
	response := httptest.NewRecorder()
	server.historyResultDetections(response, requestHTTP, webauth.Session{})
	if response.Code != 200 || !strings.Contains(response.Body.String(), "192.0.2.1") {
		t.Fatalf("isolated result UI API: %d %s", response.Code, response.Body.String())
	}
	for name, data := range map[string]string{"live.log": line, "live.log.1": line} {
		if err := os.WriteFile(filepath.Join(root, name), []byte(data), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	status, err := m.rewriteStatus()
	if err != nil || !status.Rules["login"].Ready {
		t.Fatalf("archive availability: %+v %v", status, err)
	}
	comparison, err := m.rewriteRule("login")
	if err != nil {
		t.Fatal(err)
	}
	second := waitDone(comparison.ID)
	if second.State != "published" || second.Request.ParentImportID != "" || second.Result == nil || second.Result.Parsed != 2 || second.Result.Detections != 1 {
		t.Fatalf("comparison: %+v", second)
	}
	repeated, err := m.rewriteRule("login")
	if err != nil {
		t.Fatal(err)
	}
	if latest := waitDone(repeated.ID); latest.State != "published" || latest.Result.ImportID != second.Result.ImportID {
		t.Fatalf("repeat: %+v", latest)
	}
	if _, ok := m.get(comparison.ID); ok {
		t.Fatal("previous comparison was not replaced")
	}
	changed, err := m.rewriteRule("login", configservice.Document{Rules: []configservice.Rule{{
		ID: "login", Enabled: true, LogSource: "web", PathRegex: "^/login$",
		Window: "10s", Threshold: 3, GroupBy: "ip",
	}}})
	if err != nil {
		t.Fatal(err)
	}
	if latest := waitDone(changed.ID); latest.State != "published" || latest.Result == nil || latest.Result.Parsed != 2 || latest.Result.Detections != 0 {
		t.Fatalf("recalculation with saved threshold: %+v", latest)
	}
	if _, err := m.publish(context.Background(), changed.ID); err == nil {
		t.Fatal("comparison published")
	}
	if _, err := os.Stat(filepath.Join(root, "live.sqlite")); !os.IsNotExist(err) {
		t.Fatalf("live database touched: %v", err)
	}
}

func TestHistoryRewriteStatusExplainsMissingArchive(t *testing.T) {
	root := t.TempDir()
	configPath := filepath.Join(root, "config.json")
	document := `{"log_sources":{"web":"` + filepath.Join(root, "live.log") + `"},"database_path":"` + filepath.Join(root, "live.sqlite") + `","engine":{"rules":[{"id":"login","log_source":"web","path_regex":"^/login$","window":"10s","threshold":2,"group_by":"ip"}]}}`
	if err := os.WriteFile(configPath, []byte(document), 0o600); err != nil {
		t.Fatal(err)
	}
	m, err := newHistoryJobs(configPath, filepath.Join(root, "results"), []string{root})
	if err != nil {
		t.Fatal(err)
	}
	status, err := m.rewriteStatus()
	if err != nil {
		t.Fatal(err)
	}
	if !status.Configured || status.Rules["login"].Ready || !strings.Contains(status.Rules["login"].Reason, "не найдены архивные ротации") {
		t.Fatalf("missing archive status = %#v", status)
	}
}
