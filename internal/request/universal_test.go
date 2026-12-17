package request

import (
	"encoding/json"
	"net/netip"
	"reflect"
	"strings"
	"testing"
	"time"
)

func TestFromLegacyPreservesIdentityRawAndHTTPAnalytics(t *testing.T) {
	when := time.Date(2026, 12, 16, 10, 7, 8, 123456789, time.UTC)
	ip := netip.MustParseAddr("2001:db8::70")
	bytes := int64(2048)
	responseTime := int64(37)
	legacy := LegacyEvent{
		Timestamp: when, IP: ip, Method: "POST", Path: "/api/items", RawQuery: "limit=2&tag=a%2Fb",
		RawLine:  `2001:db8::70 - - [16/Dec/2026:10:07:08 +0000] "POST /api/items?limit=2&tag=a%2Fb HTTP/2.0" 202 2048`,
		Protocol: "HTTP/2.0", Status: 202, UserAgent: "golden-client/2.0", ResponseOrigin: "application",
		ResponseBytes: &bytes, ResponseTimeMillis: &responseTime,
	}
	event, err := FromLegacy("api", "nginx_custom", legacy)
	if err != nil {
		t.Fatal(err)
	}
	if !event.Timestamp.Equal(when) || event.SourceID != "api" || event.ParserID != "nginx_custom" || event.Raw != legacy.RawLine {
		t.Fatalf("event identity/raw = %+v", event)
	}
	if event.IP == nil || *event.IP != ip {
		t.Fatalf("event IP = %v, want %s", event.IP, ip)
	}
	for _, tc := range []struct {
		name      string
		wantType  FieldType
		wantValue any
	}{
		{name: "method", wantType: FieldString, wantValue: "POST"},
		{name: "path", wantType: FieldString, wantValue: "/api/items"},
		{name: "query", wantType: FieldString, wantValue: "limit=2&tag=a%2Fb"},
		{name: "protocol", wantType: FieldString, wantValue: "HTTP/2.0"},
		{name: "status", wantType: FieldInt, wantValue: int64(202)},
		{name: "user_agent", wantType: FieldString, wantValue: "golden-client/2.0"},
		{name: "bytes", wantType: FieldInt, wantValue: int64(2048)},
		{name: "response_time_ms", wantType: FieldInt, wantValue: int64(37)},
		{name: "response_origin", wantType: FieldString, wantValue: "application"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			field, ok := event.Fields[tc.name]
			if !ok || field.Type != tc.wantType || !reflect.DeepEqual(field.Value, tc.wantValue) {
				t.Fatalf("field = %#v present=%v, want type %q value %#v", field, ok, tc.wantType, tc.wantValue)
			}
		})
	}
}

func TestFromLegacyKeepsIPAndResponseMetricsOptional(t *testing.T) {
	when := time.Date(2026, 12, 16, 10, 8, 0, 0, time.UTC)
	event, err := FromLegacy("ssh", "syslog_sshd", LegacyEvent{
		Timestamp: when, Method: "SSH", Path: "/ssh/failed", Status: 401,
		RawLine: "Dec 16 10:08:00 host sshd: Failed password",
	})
	if err != nil {
		t.Fatal(err)
	}
	if event.IP != nil {
		t.Fatalf("missing legacy IP became present: %s", *event.IP)
	}
	if _, exists := event.Fields["bytes"]; exists {
		t.Fatal("missing response bytes became a typed zero")
	}
	if _, exists := event.Fields["response_time_ms"]; exists {
		t.Fatal("missing response time became a typed zero")
	}
	if len(event.Fields) != 0 {
		t.Fatalf("legacy SSH event received HTTP fields: %+v", event.Fields)
	}
	encoded, err := json.Marshal(event)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(encoded), `"ip"`) {
		t.Fatalf("absent IP was emitted in JSON: %s", encoded)
	}
	var decoded UniversalEvent
	if err := json.Unmarshal(encoded, &decoded); err != nil {
		t.Fatal(err)
	}
	if decoded.IP != nil || decoded.Raw != event.Raw || decoded.SourceID != "ssh" {
		t.Fatalf("optional event round trip = %+v", decoded)
	}
}

func TestFromLegacyOmitsSyntheticHTTPFieldsForSecurityAndJournal(t *testing.T) {
	when := time.Date(2026, 12, 16, 10, 8, 30, 0, time.UTC)
	cases := []struct {
		name  string
		event LegacyEvent
	}{
		{
			name:  "ssh",
			event: LegacyEvent{Method: "SSH", Path: "/ssh/failed", Protocol: "-", Status: 401, UserAgent: "ssh failure", ResponseOrigin: "service"},
		},
		{
			name:  "netfilter",
			event: LegacyEvent{Method: "NETFILTER", Path: "/port/tcp/22", Protocol: "tcp", Status: 403, UserAgent: "kernel record"},
		},
		{
			name:  "nginx error",
			event: LegacyEvent{Method: "NGINX_ERROR", Path: "/nginx/error", Protocol: "-", Status: 500, UserAgent: "nginx error record"},
		},
		{
			name:  "journal marker",
			event: LegacyEvent{FromJournal: true, Method: "APP", Path: "/app/denied", Protocol: "-", Status: 401, UserAgent: "journal record"},
		},
	}
	ip := netip.MustParseAddr("198.51.100.81")
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			legacy := tc.event
			legacy.Timestamp = when
			legacy.IP = ip
			legacy.RawLine = "raw " + tc.name + " message"
			bytes, responseTime := int64(90), int64(17)
			legacy.ResponseBytes, legacy.ResponseTimeMillis = &bytes, &responseTime
			event, err := FromLegacy("security", "security-parser", legacy)
			if err != nil {
				t.Fatal(err)
			}
			if len(event.Fields) != 0 {
				t.Errorf("synthetic HTTP fields were emitted: %#v", event.Fields)
			}
			if !event.Timestamp.Equal(when) || event.SourceID != "security" || event.ParserID != "security-parser" || event.Raw != legacy.RawLine {
				t.Errorf("event metadata/raw = %+v", event)
			}
			if event.IP == nil || *event.IP != ip {
				t.Errorf("event IP = %v, want %s", event.IP, ip)
			}
		})
	}
}

func TestUniversalEventJSONRoundTripPreservesAllTypedValuesAndPresence(t *testing.T) {
	ip := netip.MustParseAddr("2001:db8::80")
	dateTime := time.Date(2026, 12, 16, 10, 9, 10, 987654321, time.FixedZone("golden/+0330", 3*60*60+30*60))
	event := UniversalEvent{
		Timestamp: time.Date(2026, 12, 16, 10, 9, 11, 123456789, time.UTC),
		SourceID:  "journal",
		ParserID:  "ssh-auth",
		IP:        &ip,
		Raw:       "Failed authentication from 2001:db8::80",
		Fields: map[string]TypedField{
			"empty":    {Type: FieldString, Value: ""},
			"count":    {Type: FieldInt, Value: int64(9007199254740993)},
			"zero":     {Type: FieldInt, Value: int64(0)},
			"ratio":    {Type: FieldFloat, Value: float64(3.125)},
			"disabled": {Type: FieldBool, Value: false},
			"trusted":  {Type: FieldBool, Value: true},
			"peer":     {Type: FieldIP, Value: netip.MustParseAddr("192.0.2.80")},
			"when":     {Type: FieldDateTime, Value: dateTime},
		},
	}
	encoded, err := json.Marshal(event)
	if err != nil {
		t.Fatal(err)
	}
	var decoded UniversalEvent
	if err := json.Unmarshal(encoded, &decoded); err != nil {
		t.Fatal(err)
	}
	if !decoded.Timestamp.Equal(event.Timestamp) || decoded.Timestamp.Nanosecond() != event.Timestamp.Nanosecond() {
		t.Errorf("event timestamp = %s, want %s", decoded.Timestamp.Format(time.RFC3339Nano), event.Timestamp.Format(time.RFC3339Nano))
	}
	if decoded.SourceID != event.SourceID || decoded.ParserID != event.ParserID || decoded.Raw != event.Raw || decoded.IP == nil || *decoded.IP != ip {
		t.Errorf("event metadata round trip = %+v", decoded)
	}
	for name, want := range event.Fields {
		got, ok := decoded.Fields[name]
		if !ok || got.Type != want.Type {
			t.Errorf("field %q = %#v present=%v, want %#v", name, got, ok, want)
			continue
		}
		if name == "when" {
			gotTime, gotOK := got.Value.(time.Time)
			wantTime, wantOK := want.Value.(time.Time)
			if !gotOK || !wantOK || !gotTime.Equal(wantTime) || gotTime.Nanosecond() != wantTime.Nanosecond() {
				t.Errorf("datetime field %q = %#v, want %#v", name, got.Value, want.Value)
			}
		} else if !reflect.DeepEqual(got.Value, want.Value) {
			t.Errorf("field %q = %#v, want %#v", name, got.Value, want.Value)
		}
	}
	if _, exists := decoded.Fields["missing"]; exists {
		t.Fatal("a missing field appeared after JSON round trip")
	}
	if got := decoded.Fields["count"].Value; got != int64(9007199254740993) {
		t.Errorf("large int round trip = %#v (%T)", got, got)
	}
	if got := decoded.Fields["when"].Value.(time.Time); !got.Equal(dateTime) || got.Nanosecond() != dateTime.Nanosecond() {
		t.Errorf("datetime field = %s, want %s", got.Format(time.RFC3339Nano), dateTime.Format(time.RFC3339Nano))
	}
}

func TestUniversalEventRejectsInvalidPresentIP(t *testing.T) {
	invalid := netip.Addr{}
	event := minimalUniversalEvent()
	event.IP = &invalid
	if err := event.Validate(); err == nil {
		t.Fatal("invalid present IP passed validation")
	}
	if _, err := json.Marshal(event); err == nil {
		t.Fatal("invalid present IP was serialized")
	}
	for _, document := range []string{
		`{"timestamp":"2026-12-16T10:00:00Z","source":"web","parser":"nginx","ip":"not-an-ip"}`,
		`{"timestamp":"2026-12-16T10:00:00Z","source":"web","parser":"nginx","ip":"fe80::1%eth0"}`,
	} {
		var decoded UniversalEvent
		if err := json.Unmarshal([]byte(document), &decoded); err == nil {
			t.Errorf("invalid present IP was accepted: %s", document)
		}
	}
}

func TestUniversalEventRequiresTimestampAndIDs(t *testing.T) {
	cases := []struct {
		name   string
		mutate func(*UniversalEvent)
	}{
		{name: "timestamp", mutate: func(event *UniversalEvent) { event.Timestamp = time.Time{} }},
		{name: "source ID", mutate: func(event *UniversalEvent) { event.SourceID = "" }},
		{name: "parser ID", mutate: func(event *UniversalEvent) { event.ParserID = "" }},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			event := minimalUniversalEvent()
			tc.mutate(&event)
			if err := event.Validate(); err == nil {
				t.Fatal("incomplete event passed validation")
			}
			if _, err := json.Marshal(event); err == nil {
				t.Fatal("incomplete event was serialized")
			}
		})
	}
}

func TestTypedFieldRejectsTypeMismatchNullAndUnknownKind(t *testing.T) {
	for _, document := range []string{
		`{"type":"int","value":"3"}`,
		`{"type":"bool","value":0}`,
		`{"type":"string","value":null}`,
		`{"type":"ip","value":"invalid"}`,
		`{"type":"unknown","value":1}`,
	} {
		var field TypedField
		if err := json.Unmarshal([]byte(document), &field); err == nil {
			t.Errorf("invalid typed field was accepted: %s", document)
		}
	}
	if _, err := json.Marshal(TypedField{Type: FieldInt, Value: 3}); err == nil {
		t.Fatal("int field with a Go int instead of int64 was accepted")
	}
}

func minimalUniversalEvent() UniversalEvent {
	return UniversalEvent{
		Timestamp: time.Date(2026, 12, 16, 10, 10, 0, 0, time.UTC),
		SourceID:  "web",
		ParserID:  "nginx_custom",
	}
}
