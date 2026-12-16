package storage

import (
	"context"
	"path/filepath"
	"testing"
	"time"

	"github.com/it-nsk/logban/internal/metrics"
)

func TestHistoryBatchPublishAndReplacementKeepTrafficProjectionsInParity(t *testing.T) {
	ctx := context.Background()
	root := t.TempDir()
	from := time.Unix(100, 0).UTC()
	to := from.Add(15 * time.Second)

	makeResult := func(path, importID string, sample metrics.Sample) {
		t.Helper()
		result, err := Open(path)
		if err != nil {
			t.Fatal(err)
		}
		batch, err := result.BeginHistoryBatch(ctx, importID)
		if err != nil {
			result.Close()
			t.Fatal(err)
		}
		if err := batch.WriteTrafficSamples(ctx, []metrics.Sample{sample}); err != nil {
			batch.Rollback()
			result.Close()
			t.Fatal(err)
		}
		if err := batch.RecordImport(ctx, HistoryImportRecord{ID: importID, SourceID: "web", CreatedAt: from, FirstEvent: from, LastEvent: to}); err != nil {
			batch.Rollback()
			result.Close()
			t.Fatal(err)
		}
		if err := batch.RecordCoverage(ctx, HistoryCoverageRecord{ImportID: importID, SourceID: "web", AnalysisConfigID: "test", ObservedFrom: from, ObservedTo: to, RequestedFrom: from, RequestedTo: to, WarmupFrom: from.Add(-time.Minute), WarmupComplete: true}); err != nil {
			batch.Rollback()
			result.Close()
			t.Fatal(err)
		}
		if err := batch.Commit(); err != nil {
			result.Close()
			t.Fatal(err)
		}
		if err := result.Close(); err != nil {
			t.Fatal(err)
		}
	}
	assertParity := func(store *Store, where string, args ...any) {
		t.Helper()
		queries := []string{
			`SELECT COUNT(*) FROM (SELECT bucket_start_unix,interval_seconds,requests,matched_requests,response_bytes,known_response_byte_rows FROM traffic_samples ` + where + ` EXCEPT SELECT bucket_start_unix,interval_seconds,requests,matched_requests,response_bytes,known_response_byte_rows FROM sample_traffic ` + where + `)`,
			`SELECT COUNT(*) FROM (SELECT bucket_start_unix,interval_seconds,requests,matched_requests,response_bytes,known_response_byte_rows FROM sample_traffic ` + where + ` EXCEPT SELECT bucket_start_unix,interval_seconds,requests,matched_requests,response_bytes,known_response_byte_rows FROM traffic_samples ` + where + `)`,
			`SELECT COUNT(*) FROM (SELECT source_id,bucket_start_unix,interval_seconds,requests,matched_requests,response_bytes,known_response_byte_rows FROM traffic_samples_by_source ` + where + ` EXCEPT SELECT source_id,bucket_start_unix,interval_seconds,requests,matched_requests,response_bytes,known_response_byte_rows FROM sample_traffic_by_source ` + where + `)`,
			`SELECT COUNT(*) FROM (SELECT source_id,bucket_start_unix,interval_seconds,requests,matched_requests,response_bytes,known_response_byte_rows FROM sample_traffic_by_source ` + where + ` EXCEPT SELECT source_id,bucket_start_unix,interval_seconds,requests,matched_requests,response_bytes,known_response_byte_rows FROM traffic_samples_by_source ` + where + `)`,
			`SELECT COUNT(*) FROM (SELECT source_id,bucket_start_unix,min_ms,max_ms,total_ms,rows FROM response_time_samples ` + where + ` EXCEPT SELECT source_id,bucket_start_unix,min_ms,max_ms,total_ms,rows FROM sample_response_time ` + where + `)`,
			`SELECT COUNT(*) FROM (SELECT source_id,bucket_start_unix,min_ms,max_ms,total_ms,rows FROM sample_response_time ` + where + ` EXCEPT SELECT source_id,bucket_start_unix,min_ms,max_ms,total_ms,rows FROM response_time_samples ` + where + `)`,
			`SELECT COUNT(*) FROM (SELECT import_id,source_id,bucket_start_unix,interval_seconds,requests,matched_requests,response_bytes,known_response_byte_rows FROM history_traffic_samples ` + where + ` EXCEPT SELECT import_id,source_id,bucket_start_unix,interval_seconds,requests,matched_requests,response_bytes,known_response_byte_rows FROM sample_history_traffic ` + where + `)`,
			`SELECT COUNT(*) FROM (SELECT import_id,source_id,bucket_start_unix,interval_seconds,requests,matched_requests,response_bytes,known_response_byte_rows FROM sample_history_traffic ` + where + ` EXCEPT SELECT import_id,source_id,bucket_start_unix,interval_seconds,requests,matched_requests,response_bytes,known_response_byte_rows FROM history_traffic_samples ` + where + `)`,
			`SELECT COUNT(*) FROM (SELECT import_id,source_id,bucket_start_unix,min_ms,max_ms,total_ms,rows FROM history_response_time_samples ` + where + ` EXCEPT SELECT import_id,source_id,bucket_start_unix,min_ms,max_ms,total_ms,rows FROM sample_history_response_time ` + where + `)`,
			`SELECT COUNT(*) FROM (SELECT import_id,source_id,bucket_start_unix,min_ms,max_ms,total_ms,rows FROM sample_history_response_time ` + where + ` EXCEPT SELECT import_id,source_id,bucket_start_unix,min_ms,max_ms,total_ms,rows FROM history_response_time_samples ` + where + `)`,
		}
		for _, query := range queries {
			var count int
			if err := store.db.QueryRow(query, args...).Scan(&count); err != nil {
				t.Fatal(err)
			}
			if count != 0 {
				t.Fatalf("traffic projections differ: %d rows for %s", count, query)
			}
		}
	}
	firstSample := metrics.Sample{SourceID: "web", BucketStartUnix: from.Unix(), IntervalSeconds: 15, Requests: 4, MatchedRequests: 2, ResponseBytes: 80, KnownResponseByteRows: 3, ResponseTimeMinMillis: 3, ResponseTimeMaxMillis: 7, ResponseTimeTotalMillis: 10, ResponseTimeRows: 2}
	firstPath := filepath.Join(root, "first.sqlite")
	makeResult(firstPath, "first", firstSample)
	first, err := Open(firstPath)
	if err != nil {
		t.Fatal(err)
	}
	assertParity(first, "WHERE bucket_start_unix=?", from.Unix(), from.Unix())
	first.Close()

	live, err := Open(filepath.Join(root, "live.sqlite"))
	if err != nil {
		t.Fatal(err)
	}
	defer live.Close()
	if _, err := live.PublishHistoricalResult(ctx, firstPath, "first", "web", from, to); err != nil {
		t.Fatal(err)
	}
	assertParity(live, "WHERE bucket_start_unix=?", from.Unix(), from.Unix())
	var responseMin, responseMax, responseTotal, responseRows int
	if err := live.db.QueryRow("SELECT min_ms,max_ms,total_ms,rows FROM sample_response_time WHERE source_id='web' AND bucket_start_unix=?", from.Unix()).Scan(&responseMin, &responseMax, &responseTotal, &responseRows); err != nil {
		t.Fatal(err)
	}
	if responseMin != 3 || responseMax != 7 || responseTotal != 10 || responseRows != 2 {
		t.Fatalf("first published response-time=%d/%d/%d/%d", responseMin, responseMax, responseTotal, responseRows)
	}
	assertNoHistoricalResponseTotal := func() {
		t.Helper()
		for _, table := range []string{"response_time_samples", "sample_response_time"} {
			var count int
			if err := live.db.QueryRow("SELECT COUNT(*) FROM "+table+" WHERE source_id='' AND bucket_start_unix=?", from.Unix()).Scan(&count); err != nil {
				t.Fatal(err)
			}
			if count != 0 {
				t.Fatalf("%s has unexpected empty-source historical aggregate", table)
			}
		}
	}
	assertNoHistoricalResponseTotal()

	secondSample := metrics.Sample{SourceID: "web", BucketStartUnix: from.Unix(), IntervalSeconds: 15, Requests: 6, MatchedRequests: 4, ResponseBytes: 120, KnownResponseByteRows: 5, ResponseTimeMinMillis: 4, ResponseTimeMaxMillis: 8, ResponseTimeTotalMillis: 12, ResponseTimeRows: 3}
	secondPath := filepath.Join(root, "second.sqlite")
	makeResult(secondPath, "second", secondSample)
	second, err := Open(secondPath)
	if err != nil {
		t.Fatal(err)
	}
	assertParity(second, "WHERE bucket_start_unix=?", from.Unix(), from.Unix())
	second.Close()
	if _, err := live.PublishHistoricalResult(ctx, secondPath, "second", "web", from, to); err != nil {
		t.Fatal(err)
	}
	assertParity(live, "WHERE bucket_start_unix=?", from.Unix(), from.Unix())
	for table, want := range map[string]int{"history_traffic_samples": 1, "sample_history_traffic": 1, "history_response_time_samples": 2, "sample_history_response_time": 2} {
		var count int
		if err := live.db.QueryRow("SELECT COUNT(*) FROM "+table+" WHERE bucket_start_unix=?", from.Unix()).Scan(&count); err != nil {
			t.Fatal(err)
		}
		if count != want {
			t.Fatalf("%s rows after replacement=%d, want %d", table, count, want)
		}
	}
	var requests, matched, bytes, known int
	if err := live.db.QueryRow("SELECT requests,matched_requests,response_bytes,known_response_byte_rows FROM sample_traffic WHERE bucket_start_unix=?", from.Unix()).Scan(&requests, &matched, &bytes, &known); err != nil {
		t.Fatal(err)
	}
	if requests != 6 || matched != 4 || bytes != 120 || known != 5 {
		t.Fatalf("replacement totals requests=%d matched=%d bytes=%d known=%d", requests, matched, bytes, known)
	}
	if err := live.db.QueryRow("SELECT min_ms,max_ms,total_ms,rows FROM sample_response_time WHERE source_id='web' AND bucket_start_unix=?", from.Unix()).Scan(&responseMin, &responseMax, &responseTotal, &responseRows); err != nil {
		t.Fatal(err)
	}
	if responseMin != 3 || responseMax != 8 || responseTotal != 22 || responseRows != 5 {
		t.Fatalf("response-time replacement behavior=%d/%d/%d/%d", responseMin, responseMax, responseTotal, responseRows)
	}
	assertNoHistoricalResponseTotal()
}

func TestPublishHistoricalResultRollsBackWhenHistoryProjectionFails(t *testing.T) {
	ctx := context.Background()
	root := t.TempDir()
	resultPath := filepath.Join(root, "result.sqlite")
	from := time.Unix(100, 0).UTC()
	to := from.Add(15 * time.Second)
	result, err := Open(resultPath)
	if err != nil {
		t.Fatal(err)
	}
	batch, err := result.BeginHistoryBatch(ctx, "response-failure")
	if err != nil {
		result.Close()
		t.Fatal(err)
	}
	sample := metrics.Sample{SourceID: "web", BucketStartUnix: from.Unix(), IntervalSeconds: 15, Requests: 2, MatchedRequests: 1, ResponseBytes: 10, KnownResponseByteRows: 1, ResponseTimeMinMillis: 4, ResponseTimeMaxMillis: 8, ResponseTimeTotalMillis: 12, ResponseTimeRows: 2}
	if err := batch.WriteTrafficSamples(ctx, []metrics.Sample{sample}); err != nil {
		batch.Rollback()
		result.Close()
		t.Fatal(err)
	}
	if err := batch.RecordImport(ctx, HistoryImportRecord{ID: "response-failure", SourceID: "web", CreatedAt: from, FirstEvent: from, LastEvent: to}); err != nil {
		batch.Rollback()
		result.Close()
		t.Fatal(err)
	}
	if err := batch.RecordCoverage(ctx, HistoryCoverageRecord{ImportID: "response-failure", SourceID: "web", AnalysisConfigID: "test", ObservedFrom: from, ObservedTo: to, RequestedFrom: from, RequestedTo: to, WarmupFrom: from.Add(-time.Minute), WarmupComplete: true}); err != nil {
		batch.Rollback()
		result.Close()
		t.Fatal(err)
	}
	if err := batch.Commit(); err != nil {
		result.Close()
		t.Fatal(err)
	}
	if err := result.Close(); err != nil {
		t.Fatal(err)
	}
	for _, target := range []string{"sample_history_traffic", "sample_history_response_time"} {
		t.Run(target, func(t *testing.T) {
			live, err := Open(filepath.Join(root, target+".sqlite"))
			if err != nil {
				t.Fatal(err)
			}
			defer live.Close()
			trigger := "reject_history_projection"
			if _, err := live.db.Exec(`CREATE TRIGGER ` + trigger + ` BEFORE INSERT ON ` + target + ` BEGIN SELECT RAISE(ABORT,'history projection unavailable'); END`); err != nil {
				t.Fatal(err)
			}
			if _, err := live.PublishHistoricalResult(ctx, resultPath, "response-failure", "web", from, to); err == nil {
				t.Fatalf("expected target %s write failure", target)
			}
			for _, table := range []string{"history_imports", "history_coverage", "history_traffic_samples", "sample_history_traffic", "history_response_time_samples", "sample_history_response_time", "traffic_samples", "traffic_samples_by_source", "sample_traffic", "sample_traffic_by_source", "response_time_samples", "sample_response_time"} {
				var count int
				if err := live.db.QueryRow("SELECT COUNT(*) FROM " + table).Scan(&count); err != nil {
					t.Fatal(err)
				}
				if count != 0 {
					t.Fatalf("%s retained %d rows after failed historical publish", table, count)
				}
			}
		})
	}
}
