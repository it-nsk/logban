package history

import (
	"context"
	"database/sql"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/it-nsk/logban/internal/config"
	"github.com/it-nsk/logban/internal/request"
)

func universalTestConfig(t *testing.T, fields map[string]request.FieldType, withIP bool, conditionField, conditionValue, actionType string) config.YAML09Config {
	t.Helper()
	ipCapture := ""
	pattern := `^(?P<timestamp>\S+) `
	if withIP {
		ipCapture = "ip"
		pattern += `(?P<ip>\S+) `
	}
	pattern += `(?P<path>\S+)`
	if _, ok := fields["bytes"]; ok {
		pattern += ` (?P<bytes>\d+)`
	}
	if _, ok := fields["response_time_ms"]; ok {
		pattern += ` (?P<response_time_ms>\d+)`
	}
	if _, ok := fields["user"]; ok {
		pattern += ` (?P<user>\S+)`
	}
	pattern += `$`
	dedupeFor := time.Duration(0)
	if actionType == "void" {
		dedupeFor = time.Minute
	}
	return config.YAML09Config{
		System: config.YAML09System{Database: "/tmp/logban-universal-test.sqlite", Whitelist: []string{}},
		Sources: map[string]config.YAML09Source{"auth": {Type: "file", Path: "/tmp/auth.log", Events: map[string]config.YAML09Event{
			"access": {Match: pattern, Parse: config.YAML09Parse{Timestamp: config.YAML09Timestamp{Type: "datetime", Format: "2006-01-02T15:04:05Z07:00"}, IP: ipCapture, Fields: fields}},
		}}},
		Rules:   map[string]config.YAML09Rule{"detect": {Event: "auth.access", Conditions: []config.YAML09Condition{{Field: conditionField, Operator: "equals", Value: conditionValue}}, Window: 10 * time.Second, Threshold: 2, GroupBy: []string{"ip"}, Action: "action"}},
		Actions: map[string]config.YAML09Action{"action": {Type: actionType, DedupeFor: dedupeFor}},
	}
}

func universalTestOptions(directory, output string, cfg config.YAML09Config) UniversalImportOptions {
	return UniversalImportOptions{YAMLConfig: cfg, ImportOptions: ImportOptions{
		SourceID: "auth", Directory: directory, NameRegex: `^access\.log(?:\.[0-9]+)?$`, OutputPath: output,
		Order: OrderNatural, Location: time.UTC, MaxFiles: 10, MaxInputBytes: 1 << 20,
		MaxExpandedBytes: 1 << 20, MaxLineBytes: 64 << 10, SortMemoryBytes: 1,
		MaxSortBytes: 1 << 20, TempDirectory: filepath.Dir(output), AllowMalformed: 1,
	}}
}

func TestImportUniversalForcedSpillSortsAndPersistsHTTPDetection(t *testing.T) {
	root := t.TempDir()
	logs := filepath.Join(root, "logs")
	if err := os.Mkdir(logs, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(logs, "access.log.1"), []byte("2024-01-01T00:00:02Z 192.0.2.7 /login 20 5\n2024-01-01T00:00:01Z 192.0.2.7 /login 10 3\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(logs, "access.log"), []byte("2024-01-01T00:00:03Z 192.0.2.7 /other 30 8\n"), 0600); err != nil {
		t.Fatal(err)
	}
	cfg := universalTestConfig(t, map[string]request.FieldType{"path": request.FieldString, "bytes": request.FieldInt, "response_time_ms": request.FieldInt}, true, "path", "/login", "challenge")
	options := universalTestOptions(logs, filepath.Join(root, "result.sqlite"), cfg)
	result, err := ImportUniversal(context.Background(), options)
	if err != nil {
		t.Fatal(err)
	}
	if result.Parsed != 3 || result.Ignored != 0 || result.Malformed != 0 || result.Detections != 1 || result.ImportID == "" {
		t.Fatalf("result = %+v", result)
	}
	db, err := sql.Open("sqlite3", options.OutputPath)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	assertSQLCount(t, db, "SELECT COUNT(*) FROM detections WHERE source_id='auth' AND event_id='access' AND is_void=0", 1)
	assertSQLCount(t, db, "SELECT SUM(requests) FROM traffic_samples", 3)
	assertSQLCount(t, db, "SELECT SUM(matched_requests) FROM traffic_samples", 2)
	assertSQLCount(t, db, "SELECT SUM(response_bytes) FROM traffic_samples", 60)
	assertSQLCount(t, db, "SELECT SUM(rows) FROM history_response_time_samples", 3)
	assertSQLCount(t, db, "SELECT COUNT(*) FROM history_detection_provenance", 1)
	var fields, raw string
	var detectedAt int64
	if err := db.QueryRow("SELECT fields_json,raw_event,event_time_unix_ns FROM detections").Scan(&fields, &raw, &detectedAt); err != nil {
		t.Fatal(err)
	}
	wantDetectionAt := time.Date(2024, 1, 1, 0, 0, 2, 0, time.UTC).UnixNano()
	if detectedAt != wantDetectionAt {
		t.Fatalf("detection time = %d, want second sorted event %d", detectedAt, wantDetectionAt)
	}
	var decoded map[string]any
	if err := json.Unmarshal([]byte(fields), &decoded); err != nil {
		t.Fatal(err)
	}
	if decoded["path"].(map[string]any)["value"] != "/login" || !strings.Contains(raw, "/login") {
		t.Fatalf("detection fields/raw = %s / %q", fields, raw)
	}
}

func TestImportUniversalIncludesBoundedCurrentLogSnapshot(t *testing.T) {
	root := t.TempDir()
	logs := filepath.Join(root, "logs")
	if err := os.Mkdir(logs, 0700); err != nil {
		t.Fatal(err)
	}
	active := filepath.Join(logs, "access.log")
	if err := os.WriteFile(filepath.Join(logs, "access.log.1"), []byte("2024-01-01T00:00:01Z 192.0.2.7 /login\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(active, []byte("2024-01-01T00:00:02Z 192.0.2.7 /login\n"), 0600); err != nil {
		t.Fatal(err)
	}
	cfg := universalTestConfig(t, map[string]request.FieldType{"path": request.FieldString}, true, "path", "/login", "void")
	source := cfg.Sources["auth"]
	source.Path = active
	cfg.Sources["auth"] = source
	options := universalTestOptions(logs, filepath.Join(root, "result.sqlite"), cfg)
	options.NameRegex = `^access\.log\.[0-9]+$`
	options.ImportOptions.CurrentSnapshotPath = active
	result, err := ImportUniversal(context.Background(), options)
	if err != nil {
		t.Fatal(err)
	}
	if result.Files != 2 || result.Lines != 2 || result.Parsed != 2 {
		t.Fatalf("current log snapshot was not included at its starting boundary: %+v", result)
	}
}

func TestImportUniversalSecurityFieldsNoHTTPMetricsAndProvenance(t *testing.T) {
	root := t.TempDir()
	logs := filepath.Join(root, "logs")
	if err := os.Mkdir(logs, 0700); err != nil {
		t.Fatal(err)
	}
	lines := "2024-01-01T00:00:01Z 198.51.100.8 /login root\n2024-01-01T00:00:02Z 198.51.100.8 /login root\n"
	if err := os.WriteFile(filepath.Join(logs, "access.log"), []byte(lines), 0600); err != nil {
		t.Fatal(err)
	}
	cfg := universalTestConfig(t, map[string]request.FieldType{"path": request.FieldString, "user": request.FieldString}, true, "user", "root", "void")
	options := universalTestOptions(logs, filepath.Join(root, "result.sqlite"), cfg)
	result, err := ImportUniversal(context.Background(), options)
	if err != nil {
		t.Fatal(err)
	}
	if result.Detections != 1 {
		t.Fatalf("result = %+v", result)
	}
	db, err := sql.Open("sqlite3", options.OutputPath)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	var sourceID, eventID, raw, fields string
	var isVoid int
	if err := db.QueryRow("SELECT source_id,event_id,raw_event,fields_json,is_void FROM detections").Scan(&sourceID, &eventID, &raw, &fields, &isVoid); err != nil {
		t.Fatal(err)
	}
	if sourceID != "auth" || eventID != "access" || isVoid != 1 || !strings.Contains(raw, "root") || !strings.Contains(fields, "user") {
		t.Fatalf("stored detection = %s/%s void=%d fields=%s raw=%q", sourceID, eventID, isVoid, fields, raw)
	}
	var decoded map[string]any
	if err := json.Unmarshal([]byte(fields), &decoded); err != nil {
		t.Fatal(err)
	}
	if _, exists := decoded["method"]; exists {
		t.Fatalf("event has fake method: %s", fields)
	}
	assertSQLCount(t, db, "SELECT SUM(requests) FROM traffic_samples", 2)
	assertSQLCount(t, db, "SELECT COALESCE(SUM(known_response_byte_rows),0) FROM traffic_samples", 0)
	assertSQLCount(t, db, "SELECT COUNT(*) FROM history_response_time_samples", 0)
}

func TestImportUniversalFanoutProcessesEventsAndCountsOneSourceLine(t *testing.T) {
	root := t.TempDir()
	logs := filepath.Join(root, "logs")
	if err := os.Mkdir(logs, 0700); err != nil {
		t.Fatal(err)
	}
	lines := "2024-01-01T00:00:01Z 2024-01-01T00:01:01Z 192.0.2.21 /login\n" +
		"2024-01-01T00:00:02Z 2024-01-01T00:01:02Z 192.0.2.21 /login\n"
	if err := os.WriteFile(filepath.Join(logs, "access.log"), []byte(lines), 0600); err != nil {
		t.Fatal(err)
	}
	cfg := universalTestConfig(t, map[string]request.FieldType{"path": request.FieldString}, true, "path", "/login", "challenge")
	cfg.Sources["auth"] = config.YAML09Source{Type: "file", Path: "/tmp/auth.log", Events: map[string]config.YAML09Event{
		"event_a": {Match: `^(?P<timestamp>\S+) (?P<later>\S+) (?P<ip>\S+) (?P<path>\S+)$`, Parse: config.YAML09Parse{Timestamp: config.YAML09Timestamp{Type: "datetime", Format: "2006-01-02T15:04:05Z07:00"}, IP: "ip", Fields: map[string]request.FieldType{"path": request.FieldString}}},
		"event_b": {Match: `^(?P<earlier>\S+) (?P<timestamp>\S+) (?P<ip>\S+) (?P<path>\S+)$`, Parse: config.YAML09Parse{Timestamp: config.YAML09Timestamp{Type: "datetime", Format: "2006-01-02T15:04:05Z07:00"}, IP: "ip", Fields: map[string]request.FieldType{"path": request.FieldString}}},
	}}
	ruleA := cfg.Rules["detect"]
	ruleA.Event = "auth.event_a"
	copyRule := ruleA
	cfg.Rules = map[string]config.YAML09Rule{"detect_a": ruleA, "detect_b": {Event: "auth.event_b", Conditions: copyRule.Conditions, Window: copyRule.Window, Threshold: copyRule.Threshold, GroupBy: copyRule.GroupBy, Action: copyRule.Action}}
	options := universalTestOptions(logs, filepath.Join(root, "result.sqlite"), cfg)
	result, err := ImportUniversal(context.Background(), options)
	if err != nil {
		t.Fatal(err)
	}
	if result.Parsed != 4 || result.Detections != 2 {
		t.Fatalf("fan-out result = %+v, want four events and two threshold detections", result)
	}
	db, err := sql.Open("sqlite3", options.OutputPath)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	assertSQLCount(t, db, "SELECT SUM(requests) FROM traffic_samples", 2)
	assertSQLCount(t, db, "SELECT SUM(matched_requests) FROM traffic_samples", 2)
	assertSQLCount(t, db, "SELECT COUNT(*) FROM detections WHERE event_id='event_a'", 1)
	assertSQLCount(t, db, "SELECT COUNT(*) FROM detections WHERE event_id='event_b'", 1)
}

func TestImportUniversalNoIPMalformedNoMatchAndRepeatIdentity(t *testing.T) {
	root := t.TempDir()
	logs := filepath.Join(root, "logs")
	if err := os.Mkdir(logs, 0700); err != nil {
		t.Fatal(err)
	}
	lines := "not-a-timestamp /login\n\n2024-01-01T00:00:02Z /login\n2024-01-01T00:00:03Z /login\n"
	if err := os.WriteFile(filepath.Join(logs, "access.log"), []byte(lines), 0600); err != nil {
		t.Fatal(err)
	}
	cfg := universalTestConfig(t, map[string]request.FieldType{"path": request.FieldString}, false, "path", "/login", "challenge")
	firstOptions := universalTestOptions(logs, filepath.Join(root, "first.sqlite"), cfg)
	first, err := ImportUniversal(context.Background(), firstOptions)
	if err != nil {
		t.Fatal(err)
	}
	if first.Parsed != 2 || first.Ignored != 1 || first.Malformed != 1 || first.Detections != 0 {
		t.Fatalf("result = %+v", first)
	}
	db, err := sql.Open("sqlite3", firstOptions.OutputPath)
	if err != nil {
		t.Fatal(err)
	}
	assertSQLCount(t, db, "SELECT SUM(requests) FROM traffic_samples", 2)
	assertSQLCount(t, db, "SELECT SUM(matched_requests) FROM traffic_samples", 2)
	db.Close()
	secondOptions := universalTestOptions(logs, filepath.Join(root, "second.sqlite"), cfg)
	second, err := ImportUniversal(context.Background(), secondOptions)
	if err != nil {
		t.Fatal(err)
	}
	if second.ImportID != first.ImportID {
		t.Fatalf("repeat IDs differ: %s != %s", second.ImportID, first.ImportID)
	}
	changedConfig := cfg
	changedConfig.Sources = map[string]config.YAML09Source{"auth": cfg.Sources["auth"]}
	changedSource := changedConfig.Sources["auth"]
	changedSource.Events = map[string]config.YAML09Event{"access": changedSource.Events["access"]}
	changedEvent := changedSource.Events["access"]
	changedEvent.Match = "(?:" + changedEvent.Match + ")"
	changedSource.Events["access"] = changedEvent
	changedConfig.Sources["auth"] = changedSource
	changedOptions := universalTestOptions(logs, filepath.Join(root, "changed.sqlite"), changedConfig)
	changed, err := ImportUniversal(context.Background(), changedOptions)
	if err != nil {
		t.Fatal(err)
	}
	if changed.ImportID == first.ImportID {
		t.Fatal("parser definition change did not change import identity")
	}
	readAnalysisID := func(path string) string {
		t.Helper()
		db, err := sql.Open("sqlite3", path)
		if err != nil {
			t.Fatal(err)
		}
		defer db.Close()
		var value string
		if err := db.QueryRow("SELECT analysis_config_id FROM history_coverage").Scan(&value); err != nil {
			t.Fatal(err)
		}
		return value
	}
	if readAnalysisID(firstOptions.OutputPath) == readAnalysisID(changedOptions.OutputPath) {
		t.Fatal("parser definition change did not change analysis config ID")
	}
	if _, err := ImportUniversal(context.Background(), firstOptions); err == nil {
		t.Fatal("existing output path was overwritten")
	}
	collision := universalTestOptions(logs, cfg.System.Database, cfg)
	if _, err := ImportUniversal(context.Background(), collision); err == nil || !strings.Contains(err.Error(), "configured live database") {
		t.Fatalf("configured database collision error = %v", err)
	}
}

func TestImportUniversalPeriodWarmupAndHalfOpenRange(t *testing.T) {
	root := t.TempDir()
	logs := filepath.Join(root, "logs")
	if err := os.Mkdir(logs, 0700); err != nil {
		t.Fatal(err)
	}
	base := time.Date(2024, 1, 1, 0, 0, 0, 0, time.UTC)
	var lines []string
	for _, offset := range []time.Duration{0, 5 * time.Second, 10 * time.Second, 15 * time.Second, 20 * time.Second} {
		lines = append(lines, base.Add(offset).Format("2006-01-02T15:04:05Z07:00")+" 192.0.2.9 /login")
	}
	if err := os.WriteFile(filepath.Join(logs, "access.log"), []byte(strings.Join(lines, "\n")+"\n"), 0600); err != nil {
		t.Fatal(err)
	}
	cfg := universalTestConfig(t, map[string]request.FieldType{"path": request.FieldString}, true, "path", "/login", "challenge")
	options := universalTestOptions(logs, filepath.Join(root, "period.sqlite"), cfg)
	options.From = base.Add(10 * time.Second)
	options.To = base.Add(20 * time.Second)
	result, err := ImportUniversal(context.Background(), options)
	if err != nil {
		t.Fatal(err)
	}
	if result.Parsed != 5 || result.Warmup != 2 || result.Published != 2 || result.Detections != 2 || !result.WarmupComplete {
		t.Fatalf("result = %+v", result)
	}
	db, err := sql.Open("sqlite3", options.OutputPath)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	assertSQLCount(t, db, "SELECT SUM(requests) FROM traffic_samples", 2)
	var detections int
	if err := db.QueryRow("SELECT COUNT(*) FROM detections WHERE event_time_unix_ns>=? AND event_time_unix_ns<?", options.From.UnixNano(), options.To.UnixNano()).Scan(&detections); err != nil {
		t.Fatal(err)
	}
	if detections != 2 {
		t.Fatalf("detections in half-open period = %d", detections)
	}
}
