package storage

import (
	"context"
	"path/filepath"
	"testing"

	"github.com/it-nsk/logban/internal/metrics"
)

func TestWriteTrafficSamplesKeepsLegacyAndNewProjectionsInParity(t *testing.T) {
	store, err := Open(filepath.Join(t.TempDir(), "traffic.sqlite"))
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	ctx := context.Background()
	first := []metrics.Sample{
		{SourceID: "web", BucketStartUnix: 100, IntervalSeconds: 15, Requests: 4, MatchedRequests: 2, ResponseBytes: 80, KnownResponseByteRows: 3, ResponseTimeMinMillis: 3, ResponseTimeMaxMillis: 8, ResponseTimeTotalMillis: 11, ResponseTimeRows: 2},
		{SourceID: "auth", BucketStartUnix: 100, IntervalSeconds: 15, Requests: 3, MatchedRequests: 1, ResponseBytes: 70, KnownResponseByteRows: 2, ResponseTimeMinMillis: 5, ResponseTimeMaxMillis: 7, ResponseTimeTotalMillis: 12, ResponseTimeRows: 2},
	}
	if err := store.WriteTrafficSamples(ctx, first); err != nil {
		t.Fatal(err)
	}
	second := []metrics.Sample{{SourceID: "web", BucketStartUnix: 100, IntervalSeconds: 15, Requests: 2, MatchedRequests: 1, ResponseBytes: 20, KnownResponseByteRows: 1, ResponseTimeMinMillis: 2, ResponseTimeMaxMillis: 9, ResponseTimeTotalMillis: 11, ResponseTimeRows: 1}}
	if err := store.WriteTrafficSamples(ctx, second); err != nil {
		t.Fatal(err)
	}
	for _, query := range []string{
		`SELECT COUNT(*) FROM (SELECT bucket_start_unix,interval_seconds,requests,matched_requests,response_bytes,known_response_byte_rows FROM traffic_samples EXCEPT SELECT bucket_start_unix,interval_seconds,requests,matched_requests,response_bytes,known_response_byte_rows FROM sample_traffic)`,
		`SELECT COUNT(*) FROM (SELECT bucket_start_unix,interval_seconds,requests,matched_requests,response_bytes,known_response_byte_rows FROM sample_traffic EXCEPT SELECT bucket_start_unix,interval_seconds,requests,matched_requests,response_bytes,known_response_byte_rows FROM traffic_samples)`,
		`SELECT COUNT(*) FROM (SELECT source_id,bucket_start_unix,interval_seconds,requests,matched_requests,response_bytes,known_response_byte_rows FROM traffic_samples_by_source EXCEPT SELECT source_id,bucket_start_unix,interval_seconds,requests,matched_requests,response_bytes,known_response_byte_rows FROM sample_traffic_by_source)`,
		`SELECT COUNT(*) FROM (SELECT source_id,bucket_start_unix,interval_seconds,requests,matched_requests,response_bytes,known_response_byte_rows FROM sample_traffic_by_source EXCEPT SELECT source_id,bucket_start_unix,interval_seconds,requests,matched_requests,response_bytes,known_response_byte_rows FROM traffic_samples_by_source)`,
		`SELECT COUNT(*) FROM (SELECT source_id,bucket_start_unix,min_ms,max_ms,total_ms,rows FROM response_time_samples EXCEPT SELECT source_id,bucket_start_unix,min_ms,max_ms,total_ms,rows FROM sample_response_time)`,
		`SELECT COUNT(*) FROM (SELECT source_id,bucket_start_unix,min_ms,max_ms,total_ms,rows FROM sample_response_time EXCEPT SELECT source_id,bucket_start_unix,min_ms,max_ms,total_ms,rows FROM response_time_samples)`,
	} {
		var differences int
		if err := store.db.QueryRow(query).Scan(&differences); err != nil {
			t.Fatalf("compare projections: %v", err)
		}
		if differences != 0 {
			t.Fatalf("projection differs for %q: %d rows", query, differences)
		}
	}
	var requests, matched, bytes, known int
	if err := store.db.QueryRow("SELECT requests,matched_requests,response_bytes,known_response_byte_rows FROM sample_traffic WHERE bucket_start_unix=100").Scan(&requests, &matched, &bytes, &known); err != nil {
		t.Fatal(err)
	}
	if requests != 9 || matched != 4 || bytes != 170 || known != 6 {
		t.Fatalf("new projection totals requests=%d matched=%d bytes=%d known=%d", requests, matched, bytes, known)
	}
	var responseRows int
	if err := store.db.QueryRow("SELECT COUNT(*) FROM sample_response_time").Scan(&responseRows); err != nil {
		t.Fatal(err)
	}
	if responseRows != 3 {
		t.Fatalf("response-time rows=%d, want per-source web/auth plus empty-source total", responseRows)
	}
	var minMS, maxMS, totalMS, rows int
	if err := store.db.QueryRow("SELECT min_ms,max_ms,total_ms,rows FROM sample_response_time WHERE source_id='web' AND bucket_start_unix=100").Scan(&minMS, &maxMS, &totalMS, &rows); err != nil {
		t.Fatal(err)
	}
	if minMS != 2 || maxMS != 9 || totalMS != 22 || rows != 3 {
		t.Fatalf("web response-time projection=%d/%d/%d/%d", minMS, maxMS, totalMS, rows)
	}
	if err := store.db.QueryRow("SELECT min_ms,max_ms,total_ms,rows FROM sample_response_time WHERE source_id='' AND bucket_start_unix=100").Scan(&minMS, &maxMS, &totalMS, &rows); err != nil {
		t.Fatal(err)
	}
	if minMS != 2 || maxMS != 9 || totalMS != 34 || rows != 5 {
		t.Fatalf("empty-source response-time projection=%d/%d/%d/%d", minMS, maxMS, totalMS, rows)
	}
}

func TestWriteTrafficSamplesRollsBackResponseTimeProjectionsOnFailure(t *testing.T) {
	store, err := Open(filepath.Join(t.TempDir(), "response-time-rollback.sqlite"))
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	if _, err := store.db.Exec(`CREATE TRIGGER reject_response_projection BEFORE INSERT ON sample_response_time BEGIN SELECT RAISE(ABORT,'response projection unavailable'); END`); err != nil {
		t.Fatal(err)
	}
	sample := metrics.Sample{SourceID: "web", BucketStartUnix: 100, IntervalSeconds: 15, Requests: 1, MatchedRequests: 1, ResponseTimeMinMillis: 5, ResponseTimeMaxMillis: 5, ResponseTimeTotalMillis: 5, ResponseTimeRows: 1}
	if err := store.WriteTrafficSamples(context.Background(), []metrics.Sample{sample}); err == nil {
		t.Fatal("expected response-time dual-write failure")
	}
	for _, table := range []string{"traffic_samples", "traffic_samples_by_source", "sample_traffic", "sample_traffic_by_source", "response_time_samples", "sample_response_time"} {
		var count int
		if err := store.db.QueryRow("SELECT COUNT(*) FROM " + table).Scan(&count); err != nil {
			t.Fatal(err)
		}
		if count != 0 {
			t.Fatalf("%s retained %d rows after failed transaction", table, count)
		}
	}
}

func TestWriteTrafficSamplesRollsBackBothProjectionsOnFailure(t *testing.T) {
	store, err := Open(filepath.Join(t.TempDir(), "traffic-rollback.sqlite"))
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	if _, err := store.db.Exec(`CREATE TRIGGER reject_new_projection BEFORE INSERT ON sample_traffic_by_source BEGIN SELECT RAISE(ABORT,'projection unavailable'); END`); err != nil {
		t.Fatal(err)
	}
	err = store.WriteTrafficSamples(context.Background(), []metrics.Sample{{SourceID: "web", BucketStartUnix: 100, IntervalSeconds: 15, Requests: 1, MatchedRequests: 1}})
	if err == nil {
		t.Fatal("expected dual-write failure")
	}
	for _, table := range []string{"traffic_samples", "traffic_samples_by_source", "sample_traffic", "sample_traffic_by_source"} {
		var count int
		if err := store.db.QueryRow("SELECT COUNT(*) FROM " + table).Scan(&count); err != nil {
			t.Fatal(err)
		}
		if count != 0 {
			t.Fatalf("%s retained %d rows after failed dual-write", table, count)
		}
	}
}
