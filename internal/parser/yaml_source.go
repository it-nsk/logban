package parser

import (
	"fmt"
	"math"
	"net/netip"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/it-nsk/logban/internal/request"
)

// YAMLEventDefinition is the parser-facing subset of one validated YAML 0.9
// event definition. It intentionally avoids importing config (which already
// depends on this package).
type YAMLEventDefinition struct {
	Match           string
	TimestampFormat string // Go time layout; "unix_msec" enables exact decimal Unix milliseconds.
	IP              string // named IP capture, empty when no IP is configured
	Fields          map[string]request.FieldType
}

// YAMLParseContext supplies the time assumptions required by historical
// timestamps whose layout omits a year or timezone.
type YAMLParseContext struct {
	Location *time.Location
	Year     int
}

type compiledYAMLEvent struct {
	id         string
	pattern    *regexp.Regexp
	definition YAMLEventDefinition
}

// YAMLSourceParser compiles all event match expressions once and reuses them.
type YAMLSourceParser struct {
	sourceID       string
	events         []compiledYAMLEvent
	journalTrust   *YAMLJournalTrust
	needsTimestamp bool
}

type YAMLJournalTrust struct {
	UID      string
	Units    []string
	Commands []string
}

type JournalRecord struct {
	Timestamp string
	Cursor    string
	UID       string
	Unit      string
	Command   string
	Message   string
}

// CompileYAMLSource compiles every event regex and validates capture names.
func CompileYAMLSource(sourceID string, definitions map[string]YAMLEventDefinition) (*YAMLSourceParser, error) {
	return compileYAMLSource(sourceID, definitions, true)
}

// CompileYAMLJournalSource compiles MESSAGE event templates with timestamp
// supplied by the journal envelope and requires trusted service metadata.
func CompileYAMLJournalSource(sourceID string, definitions map[string]YAMLEventDefinition, trust YAMLJournalTrust) (*YAMLSourceParser, error) {
	if len(trust.Units) == 0 {
		return nil, fmt.Errorf("source %q journald trusted units are required", sourceID)
	}
	for _, value := range append(append([]string(nil), trust.Units...), trust.Commands...) {
		if strings.TrimSpace(value) == "" {
			return nil, fmt.Errorf("source %q journald trust values must not be blank", sourceID)
		}
	}
	if trust.UID != "" {
		if _, err := strconv.ParseUint(trust.UID, 10, 32); err != nil {
			return nil, fmt.Errorf("source %q journald UID must be numeric", sourceID)
		}
	}
	compiled, err := compileYAMLSource(sourceID, definitions, false)
	if err != nil {
		return nil, err
	}
	compiled.journalTrust = &YAMLJournalTrust{UID: trust.UID, Units: append([]string(nil), trust.Units...), Commands: append([]string(nil), trust.Commands...)}
	return compiled, nil
}

func compileYAMLSource(sourceID string, definitions map[string]YAMLEventDefinition, needsTimestamp bool) (*YAMLSourceParser, error) {
	if sourceID == "" {
		return nil, fmt.Errorf("source ID is required")
	}
	if len(definitions) == 0 {
		return nil, fmt.Errorf("source %q must define at least one event", sourceID)
	}
	parser := &YAMLSourceParser{sourceID: sourceID, needsTimestamp: needsTimestamp}
	ids := make([]string, 0, len(definitions))
	for id := range definitions {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	for _, id := range ids {
		definition := definitions[id]
		if id == "" || definition.Match == "" {
			return nil, fmt.Errorf("source %q event %q requires ID and match", sourceID, id)
		}
		pattern, err := regexp.Compile(definition.Match)
		if err != nil {
			return nil, fmt.Errorf("source %q event %q regex: %w", sourceID, id, err)
		}
		captures := make(map[string]bool)
		for _, name := range pattern.SubexpNames() {
			if name != "" {
				captures[name] = true
			}
		}
		if needsTimestamp && !captures["timestamp"] {
			return nil, fmt.Errorf("source %q event %q requires named timestamp capture", sourceID, id)
		}
		if !needsTimestamp && (captures["timestamp"] || definition.TimestampFormat != "") {
			return nil, fmt.Errorf("source %q event %q gets timestamp from journald; timestamp capture/format must be omitted", sourceID, id)
		}
		if definition.IP != "" && !captures[definition.IP] {
			return nil, fmt.Errorf("source %q event %q IP capture %q is missing", sourceID, id, definition.IP)
		}
		for name, fieldType := range definition.Fields {
			if name == "" || !captures[name] {
				return nil, fmt.Errorf("source %q event %q field capture %q is missing", sourceID, id, name)
			}
			if name == "timestamp" || name == "ip" || name == definition.IP {
				return nil, fmt.Errorf("source %q event %q field capture %q is reserved", sourceID, id, name)
			}
			if !validEventFieldType(fieldType) {
				return nil, fmt.Errorf("source %q event %q field %q has unsupported type %q", sourceID, id, name, fieldType)
			}
		}
		parser.events = append(parser.events, compiledYAMLEvent{id: id, pattern: pattern, definition: definition})
	}
	return parser, nil
}

// YAMLRecordParse contains the successful event fan-out and template-local
// failures for one source line. A bad template does not discard valid siblings.
type YAMLRecordParse struct {
	Events  []request.Event
	Matched bool
	Errors  []error
}

// ParseRecords evaluates all event templates in sorted event-ID order. Lines
// matching no template are marked unmatched; each matching template is parsed
// independently so one invalid capture cannot discard valid sibling events.
func (parser *YAMLSourceParser) ParseRecords(line string, context YAMLParseContext) YAMLRecordParse {
	if parser == nil {
		return YAMLRecordParse{Errors: []error{fmt.Errorf("YAML 0.9 source parser is nil")}}
	}
	result := YAMLRecordParse{Events: make([]request.Event, 0, len(parser.events))}
	for index := range parser.events {
		event := &parser.events[index]
		indexes := event.pattern.FindStringSubmatchIndex(line)
		if indexes == nil {
			continue
		}
		result.Matched = true
		parsed, err := parseYAMLMatchedEventAt(parser.sourceID, event, line, indexes, context, nil)
		if err != nil {
			result.Errors = append(result.Errors, err)
			continue
		}
		result.Events = append(result.Events, parsed)
	}
	return result
}

// ParseJournalRecords trusts metadata before parsing MESSAGE and fans out each
// matching template independently. Timestamp is journald's exact microsecond
// realtime value; raw remains MESSAGE only.
func (parser *YAMLSourceParser) ParseJournalRecords(record JournalRecord, context YAMLParseContext) YAMLRecordParse {
	result := YAMLRecordParse{Events: make([]request.Event, 0, len(parser.events))}
	trust := parser.journalTrust
	if trust == nil || record.Message == "" || record.Cursor == "" || record.Unit == "" || !slices.Contains(trust.Units, record.Unit) ||
		(trust.UID != "" && record.UID != trust.UID) ||
		(len(trust.Commands) > 0 && !slices.Contains(trust.Commands, record.Command)) {
		return result
	}
	micros, err := strconv.ParseInt(record.Timestamp, 10, 64)
	if err != nil || micros <= 0 {
		result.Errors = append(result.Errors, fmt.Errorf("source %q has invalid journald realtime timestamp", parser.sourceID))
		return result
	}
	timestamp := time.UnixMicro(micros).UTC()
	for index := range parser.events {
		event := &parser.events[index]
		indexes := event.pattern.FindStringSubmatchIndex(record.Message)
		if indexes == nil {
			continue
		}
		result.Matched = true
		parsed, parseErr := parseYAMLMatchedEventAt(parser.sourceID, event, record.Message, indexes, context, &timestamp)
		if parseErr != nil {
			result.Errors = append(result.Errors, parseErr)
			continue
		}
		result.Events = append(result.Events, parsed)
	}
	return result
}

// ParseRecord is a compatibility helper for callers expecting one event. New
// fan-out consumers should use ParseRecords.
func (parser *YAMLSourceParser) ParseRecord(line string, context YAMLParseContext) (request.Event, error) {
	result := parser.ParseRecords(line, context)
	if !result.Matched {
		if len(result.Errors) > 0 {
			return request.Event{}, result.Errors[0]
		}
		return request.Event{}, fmt.Errorf("%w: no YAML 0.9 event matched", ErrIgnored)
	}
	if len(result.Events) > 1 {
		return request.Event{}, fmt.Errorf("ambiguous YAML 0.9 record matches events %q and %q", result.Events[0].ParserID, result.Events[1].ParserID)
	}
	if len(result.Events) == 1 {
		return result.Events[0], nil
	}
	if len(result.Errors) > 0 {
		return request.Event{}, result.Errors[0]
	}
	return request.Event{}, fmt.Errorf("YAML 0.9 record matched no valid event")
}

func parseYAMLMatchedEvent(sourceID string, match *compiledYAMLEvent, line string, captureIndexes []int, context YAMLParseContext) (request.Event, error) {
	return parseYAMLMatchedEventAt(sourceID, match, line, captureIndexes, context, nil)
}

func parseYAMLMatchedEventAt(sourceID string, match *compiledYAMLEvent, line string, captureIndexes []int, context YAMLParseContext, timestampOverride *time.Time) (request.Event, error) {
	named := make(map[string]string)
	for index, name := range match.pattern.SubexpNames() {
		if index > 0 && name != "" && captureIndexes[index*2] >= 0 {
			named[name] = line[captureIndexes[index*2]:captureIndexes[index*2+1]]
		}
	}
	var timestamp time.Time
	if timestampOverride != nil {
		timestamp = *timestampOverride
	} else {
		timestampText, ok := named["timestamp"]
		if !ok {
			// A named capture can be present with an empty value; timestamp cannot.
			return request.Event{}, fmt.Errorf("event %q captured no timestamp", match.id)
		}
		var err error
		timestamp, err = parseYAMLTimestamp(timestampText, match.definition.TimestampFormat, context)
		if err != nil {
			return request.Event{}, fmt.Errorf("event %q timestamp: %w", match.id, err)
		}
	}
	event := request.Event{Timestamp: timestamp, SourceID: sourceID, ParserID: match.id, Raw: line}
	if match.definition.IP != "" {
		if rawIP, exists := named[match.definition.IP]; exists {
			address, parseErr := netip.ParseAddr(rawIP)
			if parseErr != nil || address.Zone() != "" {
				return request.Event{}, fmt.Errorf("event %q IP capture %q is invalid", match.id, match.definition.IP)
			}
			event.IP = &address
		}
	}
	for name, fieldType := range match.definition.Fields {
		raw, exists := named[name]
		if !exists { // absent optional capture remains absent; empty capture is retained below
			continue
		}
		value, parseErr := parseYAMLField(raw, fieldType, context)
		if parseErr != nil {
			return request.Event{}, fmt.Errorf("event %q field %q: %w", match.id, name, parseErr)
		}
		if event.Fields == nil {
			event.Fields = make(map[string]request.TypedField)
		}
		event.Fields[name] = request.TypedField{Type: fieldType, Value: value}
	}
	if err := event.Validate(); err != nil {
		return request.Event{}, err
	}
	return event, nil
}

func validEventFieldType(kind request.FieldType) bool {
	switch kind {
	case request.FieldString, request.FieldInt, request.FieldFloat, request.FieldBool, request.FieldIP, request.FieldDateTime:
		return true
	default:
		return false
	}
}

func parseYAMLField(raw string, kind request.FieldType, context YAMLParseContext) (any, error) {
	switch kind {
	case request.FieldString:
		return raw, nil
	case request.FieldInt:
		value, err := strconv.ParseInt(raw, 10, 64)
		return value, err
	case request.FieldFloat:
		value, err := strconv.ParseFloat(raw, 64)
		if err == nil && (math.IsNaN(value) || math.IsInf(value, 0)) {
			err = fmt.Errorf("must be a finite number")
		}
		return value, err
	case request.FieldBool:
		return strconv.ParseBool(raw)
	case request.FieldIP:
		address, err := netip.ParseAddr(raw)
		if err == nil && address.Zone() != "" {
			err = fmt.Errorf("zoned IP is not supported")
		}
		return address, err
	case request.FieldDateTime:
		return parseYAMLTimestamp(raw, "", context)
	default:
		return nil, fmt.Errorf("unsupported field type %q", kind)
	}
}

func parseYAMLTimestamp(raw, format string, context YAMLParseContext) (time.Time, error) {
	if format == "unix_msec" {
		return parseExactUnixMillis(raw)
	}
	layouts := []string{format}
	if format == "" {
		layouts = []string{time.RFC3339Nano, "2006-01-02 15:04:05.999999999Z07:00", "2006-01-02 15:04:05", "2006-01-02T15:04:05", "Jan _2 15:04:05"}
	}
	var lastErr error
	for _, layout := range layouts {
		var parsed time.Time
		var err error
		if timestampLayoutHasZone(layout) {
			parsed, err = time.Parse(layout, raw)
		} else {
			if context.Location == nil {
				return time.Time{}, fmt.Errorf("timestamp layout without timezone requires an explicit location")
			}
			parsed, err = time.ParseInLocation(layout, raw, context.Location)
		}
		if err == nil {
			if parsed.Year() == 0 {
				if context.Year == 0 {
					return time.Time{}, fmt.Errorf("timestamp layout without year requires an explicit year")
				}
				parsed = time.Date(context.Year, parsed.Month(), parsed.Day(), parsed.Hour(), parsed.Minute(), parsed.Second(), parsed.Nanosecond(), parsed.Location())
			}
			return parsed, nil
		}
		lastErr = err
	}
	return time.Time{}, fmt.Errorf("does not match timestamp format: %w", lastErr)
}

func timestampLayoutHasZone(layout string) bool {
	return strings.Contains(layout, "Z07") || strings.Contains(layout, "-0700") || strings.Contains(layout, "-07:00") || strings.Contains(layout, "MST")
}

func parseExactUnixMillis(raw string) (time.Time, error) {
	negative := strings.HasPrefix(raw, "-")
	text := strings.TrimPrefix(strings.TrimPrefix(raw, "-"), "+")
	parts := strings.Split(text, ".")
	if len(parts) > 2 || parts[0] == "" || (len(parts) == 2 && (len(parts[1]) == 0 || len(parts[1]) > 3)) {
		return time.Time{}, fmt.Errorf("expected exact decimal Unix seconds with at most millisecond precision")
	}
	seconds, err := strconv.ParseUint(parts[0], 10, 64)
	if err != nil {
		return time.Time{}, err
	}
	fraction := int64(0)
	if len(parts) == 2 {
		fraction, err = strconv.ParseInt(parts[1]+strings.Repeat("0", 3-len(parts[1])), 10, 64)
		if err != nil {
			return time.Time{}, err
		}
	}
	limit := uint64(math.MaxInt64)
	if negative {
		limit++ // abs(math.MinInt64)
	}
	if seconds > limit/1000 {
		return time.Time{}, fmt.Errorf("Unix milliseconds overflow")
	}
	millis := seconds*1000 + uint64(fraction)
	if millis > limit {
		return time.Time{}, fmt.Errorf("Unix milliseconds overflow")
	}
	var signedMillis int64
	if negative {
		if millis == uint64(math.MaxInt64)+1 {
			signedMillis = math.MinInt64
		} else {
			signedMillis = -int64(millis)
		}
	} else {
		signedMillis = int64(millis)
	}
	sec := signedMillis / 1000
	nsec := (signedMillis % 1000) * int64(time.Millisecond)
	return time.Unix(sec, nsec).UTC(), nil
}
