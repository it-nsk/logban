package storage

import (
	"context"
	"database/sql"
	"encoding/json"
	"net/netip"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/it-nsk/logban/internal/engine"
	"github.com/it-nsk/logban/internal/request"
	_ "github.com/mattn/go-sqlite3"
)

func TestDashboardReturnsDetectionReasonAndExactRequest(t *testing.T) {
	path := filepath.Join(t.TempDir(), "details.sqlite")
	store, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	when := time.Now().Truncate(time.Second)
	event := request.LegacyEvent{
		Timestamp: when, IP: netip.MustParseAddr("203.0.113.10"), Method: "GET",
		Path: "/where2buy", RawQuery: "region=1%20UNION%20SELECT%20NULL", Protocol: "HTTP/2.0",
		Status: 200, UserAgent: "scanner", RawLine: `203.0.113.10 - - [date] "GET /where2buy?region=1%20UNION%20SELECT%20NULL HTTP/2.0" 200`,
	}
	detection := engine.Detection{
		RuleID: "web-sqli", LogSource: "web", GroupField: engine.GroupByIP, GroupValue: event.IP.String(),
		EventTimestamp: when, Count: 1, Window: time.Second, Threshold: 1, DryRun: true,
		Reason: "Query совпал с сигнатурой: UNION%20SELECT",
	}
	if err := store.RecordDetection(context.Background(), detection, event); err != nil {
		t.Fatal(err)
	}
	if err := store.Close(); err != nil {
		t.Fatal(err)
	}
	reader, err := OpenReader(path)
	if err != nil {
		t.Fatal(err)
	}
	defer reader.Close()
	dashboard, err := reader.Dashboard(context.Background(), when.Add(-time.Minute), when.Add(time.Minute), 0, 100)
	if err != nil {
		t.Fatal(err)
	}
	if len(dashboard.Detections) != 1 {
		t.Fatalf("detections = %#v", dashboard.Detections)
	}
	got := dashboard.Detections[0]
	if got.RawQuery != event.RawQuery || got.Protocol != event.Protocol || got.RawEvent != event.RawLine || got.Reason != detection.Reason {
		t.Fatalf("detection details = %#v", got)
	}
}

func TestOpenAddsDetectionDetailsWithoutLosingExistingRows(t *testing.T) {
	path := filepath.Join(t.TempDir(), "legacy.sqlite")
	db, err := sql.Open("sqlite3", path)
	if err != nil {
		t.Fatal(err)
	}
	_, err = db.Exec(`CREATE TABLE detections (
		id INTEGER PRIMARY KEY, log_source TEXT NOT NULL DEFAULT '', event_time_unix_ns INTEGER NOT NULL,
		event_time_text TEXT NOT NULL, recorded_at_unix_ms INTEGER NOT NULL, rule_id TEXT NOT NULL,
		grouping_id TEXT NOT NULL, group_values_json TEXT NOT NULL, trigger_ip TEXT NOT NULL,
		trigger_user_agent TEXT NOT NULL, method TEXT NOT NULL DEFAULT '', path TEXT NOT NULL DEFAULT '',
		status INTEGER NOT NULL DEFAULT 0, request_count INTEGER NOT NULL, window_millis INTEGER NOT NULL,
		threshold INTEGER NOT NULL, dry_run INTEGER NOT NULL, pattern_method TEXT
	);
	INSERT INTO detections (id,log_source,event_time_unix_ns,event_time_text,recorded_at_unix_ms,rule_id,grouping_id,group_values_json,trigger_ip,trigger_user_agent,method,path,status,request_count,window_millis,threshold,dry_run,pattern_method)
	VALUES (7,'web',1,'legacy',2,'web-sqli','ip','["203.0.113.10"]','203.0.113.10','agent','GET','/where2buy',200,1,1000,1,1,'GET')`)
	if err != nil {
		db.Close()
		t.Fatal(err)
	}
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}

	store, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	var id int
	var pathValue, rawQuery, protocol, rawEvent, reason, sourceID, eventID, fieldsJSON string
	var isVoid sql.NullInt64
	if err := store.db.QueryRow(`SELECT id,path,raw_query,protocol,raw_event,reason,source_id,event_id,fields_json,is_void FROM detections WHERE id=7`).Scan(&id, &pathValue, &rawQuery, &protocol, &rawEvent, &reason, &sourceID, &eventID, &fieldsJSON, &isVoid); err != nil {
		t.Fatal(err)
	}
	if id != 7 || pathValue != "/where2buy" || rawQuery != "" || protocol != "" || rawEvent != "" || reason != "" || sourceID != "web" || eventID != "" || fieldsJSON != "{}" || isVoid.Valid {
		t.Fatalf("migrated legacy row = id:%d HTTP:%q/%q/%q/%q/%q source:%q event:%q fields:%q void:%+v", id, pathValue, rawQuery, protocol, rawEvent, reason, sourceID, eventID, fieldsJSON, isVoid)
	}
	if err := store.Close(); err != nil {
		t.Fatal(err)
	}
	reopened, err := Open(path)
	if err != nil {
		t.Fatalf("reopen after additive detection migration: %v", err)
	}
	defer reopened.Close()
	var sourceAfterReopen string
	var isVoidAfterReopen sql.NullInt64
	if err := reopened.db.QueryRow(`SELECT source_id,is_void FROM detections WHERE id=7`).Scan(&sourceAfterReopen, &isVoidAfterReopen); err != nil {
		t.Fatal(err)
	}
	if sourceAfterReopen != "web" || isVoidAfterReopen.Valid {
		t.Fatalf("reopened legacy metadata source=%q is_void=%+v", sourceAfterReopen, isVoidAfterReopen)
	}
}

func TestRecordUniversalSecurityDetectionPersistsTypedFieldsWithoutHTTPValues(t *testing.T) {
	path := filepath.Join(t.TempDir(), "universal-detection.sqlite")
	store, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	when := time.Date(2026, 12, 16, 9, 10, 12, 0, time.FixedZone("+0700", 7*60*60))
	address := netip.MustParseAddr("203.0.113.12")
	event := request.UniversalEvent{
		Timestamp: when, SourceID: "auth", ParserID: "ssh_failed", IP: &address,
		Raw: "Dec 16 09:10:12 host sshd[808]: Failed password for demo from 203.0.113.12 port 50221 ssh2",
		Fields: map[string]request.TypedField{
			"reason": {Type: request.FieldString, Value: "Failed password"},
			"user":   {Type: request.FieldString, Value: "demo"},
			"port":   {Type: request.FieldInt, Value: int64(50221)},
		},
	}
	detection := engine.UniversalDetection{
		RuleID: "ssh-fail", RuleRevision: "revision", SourceID: "auth", ParserID: "ssh_failed",
		Action: "observe", ActionType: "void", GroupIP: address, EventTimestamp: when,
		Count: 3, Window: time.Minute, Threshold: 3,
	}
	id, err := store.RecordUniversalDetectionID(context.Background(), detection, event)
	if err != nil {
		t.Fatal(err)
	}
	var sourceID, eventID, fieldsJSON, rawEvent, method, parsedPath string
	var isVoid int
	if err := store.db.QueryRow(`SELECT source_id,event_id,fields_json,raw_event,method,path,is_void FROM detections WHERE id=?`, id).Scan(&sourceID, &eventID, &fieldsJSON, &rawEvent, &method, &parsedPath, &isVoid); err != nil {
		t.Fatal(err)
	}
	if sourceID != "auth" || eventID != "ssh_failed" || rawEvent != event.Raw || method != "" || parsedPath != "" || isVoid != 1 {
		t.Fatalf("persisted universal row source=%q event=%q raw=%q method=%q path=%q void=%d", sourceID, eventID, rawEvent, method, parsedPath, isVoid)
	}
	var fields map[string]request.TypedField
	if err := json.Unmarshal([]byte(fieldsJSON), &fields); err != nil {
		t.Fatal(err)
	}
	if fields["reason"].Value != "Failed password" || fields["port"].Value != int64(50221) {
		t.Fatalf("typed fields JSON = %+v", fields)
	}
	reader, err := OpenReader(path)
	if err != nil {
		t.Fatal(err)
	}
	defer reader.Close()
	page, err := reader.DetectionPage(context.Background(), when.Add(-time.Second), when.Add(time.Second), 0, 10)
	if err != nil || len(page.Detections) != 1 {
		t.Fatalf("detection page=%+v err=%v", page, err)
	}
	row := page.Detections[0]
	if row.SourceID != "auth" || row.EventID != "ssh_failed" || row.FieldsJSON != fieldsJSON || row.RawEvent != event.Raw || row.Method != "" || row.Path != "" || row.IsVoid == nil || !*row.IsVoid {
		t.Fatalf("dashboard/API detection = %+v", row)
	}
	apiRows, err := reader.Detections(context.Background(), 10)
	if err != nil || len(apiRows) != 1 || apiRows[0].SourceID != "auth" || apiRows[0].EventID != "ssh_failed" || apiRows[0].FieldsJSON != fieldsJSON || apiRows[0].RawEvent != event.Raw {
		t.Fatalf("detection API rows=%+v err=%v", apiRows, err)
	}
}

func TestUniversalHistoryBatchPublishAndRewriteKeepFieldsAndProvenance(t *testing.T) {
	ctx := context.Background()
	root := t.TempDir()
	when := time.Date(2026, 12, 16, 9, 10, 12, 0, time.UTC)
	address := netip.MustParseAddr("203.0.113.12")
	event := request.UniversalEvent{
		Timestamp: when, SourceID: "auth", ParserID: "ssh_failed", IP: &address,
		Raw: "ssh raw fixture",
		Fields: map[string]request.TypedField{
			"reason": {Type: request.FieldString, Value: "Failed password"},
			"port":   {Type: request.FieldInt, Value: int64(50221)},
		},
	}
	makeResult := func(path, importID, reason string) {
		t.Helper()
		resultStore, err := Open(path)
		if err != nil {
			t.Fatal(err)
		}
		batch, err := resultStore.BeginHistoryBatch(ctx, importID)
		if err != nil {
			resultStore.Close()
			t.Fatal(err)
		}
		resultEvent := event
		resultEvent.Fields = map[string]request.TypedField{
			"reason": {Type: request.FieldString, Value: reason},
			"port":   {Type: request.FieldInt, Value: int64(50221)},
		}
		detection := engine.UniversalDetection{
			RuleID: "ssh-fail", RuleRevision: "rev", SourceID: "auth", ParserID: "ssh_failed",
			Action: "observe", ActionType: "void", GroupIP: address, EventTimestamp: when,
			Count: 2, Window: time.Minute, Threshold: 2,
		}
		if err := batch.RecordUniversalDetection(ctx, detection, resultEvent); err != nil {
			batch.Rollback()
			resultStore.Close()
			t.Fatal(err)
		}
		if err := batch.RecordImport(ctx, HistoryImportRecord{ID: importID, SourceID: "auth", CreatedAt: when, FirstEvent: when, LastEvent: when, ManifestJSON: `{}`}); err != nil {
			batch.Rollback()
			resultStore.Close()
			t.Fatal(err)
		}
		if err := batch.RecordCoverage(ctx, HistoryCoverageRecord{ImportID: importID, SourceID: "auth", AnalysisConfigID: "analysis", ObservedFrom: when, ObservedTo: when}); err != nil {
			batch.Rollback()
			resultStore.Close()
			t.Fatal(err)
		}
		if err := batch.Commit(); err != nil {
			resultStore.Close()
			t.Fatal(err)
		}
		if err := resultStore.Close(); err != nil {
			t.Fatal(err)
		}
	}

	oldResult := filepath.Join(root, "old-result.sqlite")
	makeResult(oldResult, "old-import", "old reason")
	live, err := Open(filepath.Join(root, "live.sqlite"))
	if err != nil {
		t.Fatal(err)
	}
	defer live.Close()
	periodFrom, periodTo := when.Add(-time.Minute), when.Add(time.Minute)
	if _, err := live.PublishHistoricalResult(ctx, oldResult, "old-import", "auth", periodFrom, periodTo); err != nil {
		t.Fatal(err)
	}
	oldRows, err := live.HistoricalDetectionsForImport(ctx, "old-import")
	if err != nil || len(oldRows) != 1 {
		t.Fatalf("published history rows=%+v err=%v", oldRows, err)
	}
	assertUniversalHistoryRow := func(detectionID int64, expectedReason string) {
		t.Helper()
		var sourceID, eventID, fieldsJSON, raw string
		var isVoid sql.NullInt64
		if err := live.db.QueryRow(`SELECT source_id,event_id,fields_json,raw_event,is_void FROM detections WHERE id=?`, detectionID).Scan(&sourceID, &eventID, &fieldsJSON, &raw, &isVoid); err != nil {
			t.Fatal(err)
		}
		if sourceID != "auth" || eventID != "ssh_failed" || raw != event.Raw || !isVoid.Valid || isVoid.Int64 != 1 || !strings.Contains(fieldsJSON, expectedReason) {
			t.Fatalf("universal history detection source=%q event=%q fields=%q raw=%q is_void=%+v", sourceID, eventID, fieldsJSON, raw, isVoid)
		}
	}
	assertUniversalHistoryRow(oldRows[0].ID, "old reason")

	newResult := filepath.Join(root, "rewrite-result.sqlite")
	makeResult(newResult, "rewrite-import", "rewritten reason")
	if _, err := live.RewriteHistoricalRule(ctx, newResult, "rewrite-import", "auth", "ssh-fail", periodFrom, periodTo); err != nil {
		t.Fatal(err)
	}
	rows, err := live.HistoricalDetectionsForImport(ctx, "rewrite-import")
	if err != nil || len(rows) != 1 {
		t.Fatalf("rewritten history rows=%+v err=%v", rows, err)
	}
	assertUniversalHistoryRow(rows[0].ID, "rewritten reason")
	var remaining int
	if err := live.db.QueryRow(`SELECT COUNT(*) FROM detections WHERE rule_id='ssh-fail' AND event_time_unix_ns=?`, when.UnixNano()).Scan(&remaining); err != nil || remaining != 1 {
		t.Fatalf("post-rewrite detection count=%d err=%v", remaining, err)
	}
}
