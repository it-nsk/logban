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

func metricEvent(timestamp time.Time, responseBytes, responseTime int64) request.Event {
	event := request.Event{Timestamp: timestamp}
	if responseBytes >= 0 {
		event.ResponseBytes = &responseBytes
	}
	if responseTime >= 0 {
		event.ResponseTimeMillis = &responseTime
	}
	return event
}
