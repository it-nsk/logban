// Package metrics accumulates request totals into event-time buckets.
package metrics

import (
	"context"
	"fmt"
	"sort"
	"time"

	"github.com/it-nsk/logban/internal/request"
)

const SampleInterval = 15 * time.Second

type Sample struct {
	SourceID                string
	BucketStartUnix         int64
	IntervalSeconds         int64
	Requests                int64
	MatchedRequests         int64
	ResponseBytes           int64
	KnownResponseByteRows   int64
	ResponseTimeMinMillis   int64
	ResponseTimeMaxMillis   int64
	ResponseTimeTotalMillis int64
	ResponseTimeRows        int64
}

type SampleWriter interface {
	WriteTrafficSamples(context.Context, []Sample) error
}

type Collector struct {
	samples map[sampleKey]Sample
}

type sampleKey struct {
	sourceID string
	bucket   int64
}

func NewCollector() *Collector {
	return &Collector{samples: make(map[sampleKey]Sample)}
}

func (collector *Collector) Add(sourceID string, event request.Event, matched bool) {
	collector.add(sourceID, event.Timestamp, event.ResponseBytes, event.ResponseTimeMillis, matched)
}

// AddUniversal records one parsed UniversalEvent. Every event contributes to
// parsed-event totals across HTTP and security sources; only present integer `bytes` and `response_time_ms` fields
// contribute HTTP aggregates. Response time is already integer milliseconds;
// floating-point seconds are intentionally not inferred or converted here.
func (collector *Collector) AddUniversal(event request.UniversalEvent, matched bool) error {
	if err := event.Validate(); err != nil {
		return err
	}
	var responseBytes, responseTimeMillis *int64
	if field, exists := event.Fields["bytes"]; exists {
		if field.Type != request.FieldInt {
			return fmt.Errorf("metrics field bytes must be int")
		}
		value := field.Value.(int64)
		responseBytes = &value
	}
	if field, exists := event.Fields["response_time_ms"]; exists {
		if field.Type != request.FieldInt {
			return fmt.Errorf("metrics field response_time_ms must be int milliseconds")
		}
		value := field.Value.(int64)
		responseTimeMillis = &value
	}
	collector.add(event.SourceID, event.Timestamp, responseBytes, responseTimeMillis, matched)
	return nil
}

func (collector *Collector) add(sourceID string, timestamp time.Time, responseBytes, responseTimeMillis *int64, matched bool) {
	intervalSeconds := int64(SampleInterval / time.Second)
	bucketStart := timestamp.Unix() / intervalSeconds * intervalSeconds
	key := sampleKey{sourceID: sourceID, bucket: bucketStart}
	sample := collector.samples[key]
	sample.SourceID = sourceID
	sample.BucketStartUnix = bucketStart
	sample.IntervalSeconds = intervalSeconds
	sample.Requests++
	if matched {
		sample.MatchedRequests++
	}
	if responseBytes != nil {
		sample.ResponseBytes += *responseBytes
		sample.KnownResponseByteRows++
	}
	if responseTimeMillis != nil {
		value := *responseTimeMillis
		if sample.ResponseTimeRows == 0 || value < sample.ResponseTimeMinMillis {
			sample.ResponseTimeMinMillis = value
		}
		if value > sample.ResponseTimeMaxMillis {
			sample.ResponseTimeMaxMillis = value
		}
		sample.ResponseTimeTotalMillis += value
		sample.ResponseTimeRows++
	}
	collector.samples[key] = sample
}

func (collector *Collector) Flush(ctx context.Context, writer SampleWriter) error {
	if len(collector.samples) == 0 {
		return nil
	}

	keys := make([]sampleKey, 0, len(collector.samples))
	for key := range collector.samples {
		keys = append(keys, key)
	}
	sort.Slice(keys, func(left, right int) bool {
		if keys[left].bucket == keys[right].bucket {
			return keys[left].sourceID < keys[right].sourceID
		}
		return keys[left].bucket < keys[right].bucket
	})

	samples := make([]Sample, 0, len(keys))
	for _, key := range keys {
		samples = append(samples, collector.samples[key])
	}
	if err := writer.WriteTrafficSamples(ctx, samples); err != nil {
		return err
	}
	clear(collector.samples)
	return nil
}
