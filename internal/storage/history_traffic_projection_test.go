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
	firstSample := metrics.Sample{SourceID: "web", BucketStartUnix: from.Unix(), IntervalSeconds: 15, Requests: 4, MatchedRequests: 2, ResponseBytes: 80, KnownResponseByteRows: 3}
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

	secondSample := metrics.Sample{SourceID: "web", BucketStartUnix: from.Unix(), IntervalSeconds: 15, Requests: 6, MatchedRequests: 4, ResponseBytes: 120, KnownResponseByteRows: 5}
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
	var requests, matched, bytes, known int
	if err := live.db.QueryRow("SELECT requests,matched_requests,response_bytes,known_response_byte_rows FROM sample_traffic WHERE bucket_start_unix=?", from.Unix()).Scan(&requests, &matched, &bytes, &known); err != nil {
		t.Fatal(err)
	}
	if requests != 6 || matched != 4 || bytes != 120 || known != 5 {
		t.Fatalf("replacement totals requests=%d matched=%d bytes=%d known=%d", requests, matched, bytes, known)
	}
}
