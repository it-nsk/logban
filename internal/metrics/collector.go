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

func (collector *Collector) Add(sourceID string, event request.LegacyEvent, matched bool) {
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
	line, err := ResolveUniversalLineMetrics([]request.UniversalEvent{event})
	if err != nil {
		return err
	}
	collector.AddUniversalLineMetrics(line, matched)
	return nil
}

// UniversalLineMetrics is the source-line projection used when a single input
// line fans out into several parsed events. Timestamp is the earliest event
// time; equal times use the lexicographically smallest parser ID.
type UniversalLineMetrics struct {
	SourceID           string
	Timestamp          time.Time
	ResponseBytes      *int64
	ResponseTimeMillis *int64
}

// ResolveUniversalLineMetrics combines event-level fields into one source-line
// contribution. Equal duplicate values count once; conflicting values are
// omitted from that aggregate field.
func ResolveUniversalLineMetrics(events []request.UniversalEvent) (UniversalLineMetrics, error) {
	if len(events) == 0 {
		return UniversalLineMetrics{}, fmt.Errorf("source line requires at least one valid event")
	}
	line := UniversalLineMetrics{SourceID: events[0].SourceID, Timestamp: events[0].Timestamp}
	earliestParserID := events[0].ParserID
	var bytesValue, responseTimeValue int64
	var hasBytes, bytesConflict, hasResponseTime, responseTimeConflict bool
	for _, event := range events {
		if err := event.Validate(); err != nil {
			return UniversalLineMetrics{}, err
		}
		if event.SourceID != line.SourceID {
			return UniversalLineMetrics{}, fmt.Errorf("source line contains events from different sources")
		}
		if event.Timestamp.Before(line.Timestamp) || (event.Timestamp.Equal(line.Timestamp) && event.ParserID < earliestParserID) {
			line.Timestamp = event.Timestamp
			earliestParserID = event.ParserID
		}
		if field, exists := event.Fields["bytes"]; exists {
			if field.Type != request.FieldInt {
				return UniversalLineMetrics{}, fmt.Errorf("metrics field bytes must be int")
			}
			value := field.Value.(int64)
			if hasBytes && bytesValue != value {
				bytesConflict = true
			}
			bytesValue, hasBytes = value, true
		}
		if field, exists := event.Fields["response_time_ms"]; exists {
			if field.Type != request.FieldInt {
				return UniversalLineMetrics{}, fmt.Errorf("metrics field response_time_ms must be int milliseconds")
			}
			value := field.Value.(int64)
			if hasResponseTime && responseTimeValue != value {
				responseTimeConflict = true
			}
			responseTimeValue, hasResponseTime = value, true
		}
	}
	if hasBytes && !bytesConflict {
		line.ResponseBytes = &bytesValue
	}
	if hasResponseTime && !responseTimeConflict {
		line.ResponseTimeMillis = &responseTimeValue
	}
	return line, nil
}

// AddUniversalLine records one request row regardless of parser fan-out.
func (collector *Collector) AddUniversalLine(events []request.UniversalEvent, matched bool) error {
	line, err := ResolveUniversalLineMetrics(events)
	if err != nil {
		return err
	}
	collector.AddUniversalLineMetrics(line, matched)
	return nil
}

// AddUniversalLineMetrics adds a pre-resolved line contribution. History uses
// this when sibling events are separated by global event-time sorting.
func (collector *Collector) AddUniversalLineMetrics(line UniversalLineMetrics, matched bool) {
	collector.add(line.SourceID, line.Timestamp, line.ResponseBytes, line.ResponseTimeMillis, matched)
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
