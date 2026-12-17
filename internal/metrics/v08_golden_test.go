package metrics

import (
	"context"
	"errors"
	"reflect"
	"testing"
	"time"

	"github.com/it-nsk/logban/internal/request"
)

type goldenSampleWriter struct {
	calls [][]Sample
	err   error
}

func (writer *goldenSampleWriter) WriteTrafficSamples(_ context.Context, samples []Sample) error {
	writer.calls = append(writer.calls, append([]Sample(nil), samples...))
	return writer.err
}

func TestV08GoldenHTTPMetricBucketsAndResponseAggregates(t *testing.T) {
	collector := NewCollector()
	base := time.Unix(1_700_000_014, 0).UTC()
	collector.Add("web", metricEvent(base.Add(500*time.Millisecond), 100, 12), true)
	collector.Add("web", metricEvent(base.Add(700*time.Millisecond), -1, 30), false)
	collector.Add("api", metricEvent(base.Add(900*time.Millisecond), 5, 5), true)
	collector.Add("web", metricEvent(base.Add(11*time.Second), 900, -1), true)

	writer := &goldenSampleWriter{}
	if err := collector.Flush(context.Background(), writer); err != nil {
		t.Fatal(err)
	}
	if len(writer.calls) != 1 || len(writer.calls[0]) != 3 {
		t.Fatalf("flush calls = %#v, want one batch with three buckets", writer.calls)
	}
	want := []Sample{
		{
			SourceID: "api", BucketStartUnix: 1_700_000_010, IntervalSeconds: 15,
			Requests: 1, MatchedRequests: 1, ResponseBytes: 5, KnownResponseByteRows: 1,
			ResponseTimeMinMillis: 5, ResponseTimeMaxMillis: 5, ResponseTimeTotalMillis: 5, ResponseTimeRows: 1,
		},
		{
			SourceID: "web", BucketStartUnix: 1_700_000_010, IntervalSeconds: 15,
			Requests: 2, MatchedRequests: 1, ResponseBytes: 100, KnownResponseByteRows: 1,
			ResponseTimeMinMillis: 12, ResponseTimeMaxMillis: 30, ResponseTimeTotalMillis: 42, ResponseTimeRows: 2,
		},
		{
			SourceID: "web", BucketStartUnix: 1_700_000_025, IntervalSeconds: 15,
			Requests: 1, MatchedRequests: 1, ResponseBytes: 900, KnownResponseByteRows: 1,
		},
	}
	if !reflect.DeepEqual(writer.calls[0], want) {
		t.Fatalf("HTTP metric samples = %#v, want %#v", writer.calls[0], want)
	}
	if err := collector.Flush(context.Background(), writer); err != nil {
		t.Fatal(err)
	}
	if len(writer.calls) != 1 {
		t.Fatalf("successful flush retained samples: calls=%d", len(writer.calls))
	}
}

func TestV08GoldenMetricFlushKeepsSamplesAfterStorageFailure(t *testing.T) {
	collector := NewCollector()
	collector.Add("web", metricEvent(time.Unix(1_700_000_010, 0).UTC(), 1, 1), true)
	writer := &goldenSampleWriter{err: errors.New("database unavailable")}
	if err := collector.Flush(context.Background(), writer); err == nil {
		t.Fatal("storage failure was hidden")
	}
	writer.err = nil
	if err := collector.Flush(context.Background(), writer); err != nil {
		t.Fatal(err)
	}
	if len(writer.calls) != 2 || len(writer.calls[0]) != 1 || len(writer.calls[1]) != 1 {
		t.Fatalf("retry batches = %#v, want the same sample retried", writer.calls)
	}
	if !reflect.DeepEqual(writer.calls[0], writer.calls[1]) {
		t.Fatalf("retry sample changed: first=%+v retry=%+v", writer.calls[0], writer.calls[1])
	}
}

func TestUniversalMetricsParityAndSecurityWithoutHTTPAggregates(t *testing.T) {
	base := time.Unix(1_700_000_014, 0).UTC()
	bytes, responseTime := int64(731), int64(125)
	legacyCollector := NewCollector()
	legacyCollector.Add("web", request.LegacyEvent{Timestamp: base, ResponseBytes: &bytes, ResponseTimeMillis: &responseTime}, true)

	universalCollector := NewCollector()
	httpEvent := request.UniversalEvent{
		Timestamp: base, SourceID: "web", ParserID: "nginx_access",
		Fields: map[string]request.TypedField{
			"bytes":            {Type: request.FieldInt, Value: bytes},
			"response_time_ms": {Type: request.FieldInt, Value: responseTime},
		},
	}
	if err := universalCollector.AddUniversal(httpEvent, true); err != nil {
		t.Fatal(err)
	}
	legacyWriter, universalWriter := &goldenSampleWriter{}, &goldenSampleWriter{}
	if err := legacyCollector.Flush(context.Background(), legacyWriter); err != nil {
		t.Fatal(err)
	}
	if err := universalCollector.Flush(context.Background(), universalWriter); err != nil {
		t.Fatal(err)
	}
	if len(legacyWriter.calls) != 1 || len(universalWriter.calls) != 1 || len(legacyWriter.calls[0]) != 1 || len(universalWriter.calls[0]) != 1 {
		t.Fatalf("legacy/universal metric batches = %#v / %#v", legacyWriter.calls, universalWriter.calls)
	}
	if !reflect.DeepEqual(legacyWriter.calls[0][0], universalWriter.calls[0][0]) {
		t.Fatalf("legacy/universal samples differ: %+v / %+v", legacyWriter.calls[0][0], universalWriter.calls[0][0])
	}

	securityCollector := NewCollector()
	securityEvent := request.UniversalEvent{
		Timestamp: base.Add(time.Second), SourceID: "auth", ParserID: "ssh_failed",
		Fields: map[string]request.TypedField{"reason": {Type: request.FieldString, Value: "Failed password"}},
	}
	if err := securityCollector.AddUniversal(securityEvent, true); err != nil {
		t.Fatal(err)
	}
	securityWriter := &goldenSampleWriter{}
	if err := securityCollector.Flush(context.Background(), securityWriter); err != nil {
		t.Fatal(err)
	}
	if len(securityWriter.calls) != 1 || len(securityWriter.calls[0]) != 1 {
		t.Fatalf("security metric batches = %#v", securityWriter.calls)
	}
	sample := securityWriter.calls[0][0]
	if sample.Requests != 1 || sample.MatchedRequests != 1 {
		t.Errorf("security parsed-event counts = requests %d matched %d", sample.Requests, sample.MatchedRequests)
	}
	if sample.KnownResponseByteRows != 0 || sample.ResponseBytes != 0 || sample.ResponseTimeRows != 0 || sample.ResponseTimeTotalMillis != 0 {
		t.Errorf("security event created HTTP aggregates: %+v", sample)
	}
}

func TestUniversalLineMetricsDeduplicatesFieldsAndSkipsConflicts(t *testing.T) {
	base := time.Unix(1_700_000_014, 0).UTC()
	firstBytes, secondBytes := int64(100), int64(200)
	responseTime := int64(37)
	events := []request.UniversalEvent{
		{Timestamp: base.Add(time.Second), SourceID: "web", ParserID: "zeta", Fields: map[string]request.TypedField{
			"bytes": {Type: request.FieldInt, Value: secondBytes},
		}},
		{Timestamp: base, SourceID: "web", ParserID: "alpha", Fields: map[string]request.TypedField{
			"bytes":            {Type: request.FieldInt, Value: firstBytes},
			"response_time_ms": {Type: request.FieldInt, Value: responseTime},
		}},
		{Timestamp: base, SourceID: "web", ParserID: "beta", Fields: map[string]request.TypedField{
			"bytes":            {Type: request.FieldInt, Value: secondBytes},
			"response_time_ms": {Type: request.FieldInt, Value: responseTime},
		}},
	}
	metricWriter := &goldenSampleWriter{}
	collector := NewCollector()
	if err := collector.AddUniversalLine(events, true); err != nil {
		t.Fatal(err)
	}
	if err := collector.Flush(context.Background(), metricWriter); err != nil {
		t.Fatal(err)
	}
	if len(metricWriter.calls) != 1 || len(metricWriter.calls[0]) != 1 {
		t.Fatalf("line metrics batches = %#v", metricWriter.calls)
	}
	sample := metricWriter.calls[0][0]
	if sample.Requests != 1 || sample.MatchedRequests != 1 || sample.BucketStartUnix != 1_700_000_010 {
		t.Fatalf("line counts/bucket = %+v", sample)
	}
	if sample.KnownResponseByteRows != 0 || sample.ResponseBytes != 0 {
		t.Fatalf("conflicting bytes were aggregated: %+v", sample)
	}
	if sample.ResponseTimeRows != 1 || sample.ResponseTimeTotalMillis != responseTime {
		t.Fatalf("identical response time wasn't deduplicated: %+v", sample)
	}
}

func metricEvent(timestamp time.Time, responseBytes, responseTime int64) request.LegacyEvent {
	event := request.LegacyEvent{Timestamp: timestamp}
	if responseBytes >= 0 {
		event.ResponseBytes = &responseBytes
	}
	if responseTime >= 0 {
		event.ResponseTimeMillis = &responseTime
	}
	return event
}
