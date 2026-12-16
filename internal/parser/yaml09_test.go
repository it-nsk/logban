package parser

import (
	"errors"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/it-nsk/logban/internal/request"
)

func TestYAML09SourceParserTypedValuesAndRaw(t *testing.T) {
	definitions := map[string]YAML09EventDefinition{
		"record": {
			Match:           `^(?P<timestamp>[^ ]+) (?P<ip>[^ ]+) (?P<text>[^|]*)\|(?P<count>[0-9]+)\|(?P<ratio>[^|]+)\|(?P<enabled>true|false)\|(?P<address>[^|]+)\|(?P<when>[^|]+)$`,
			TimestampFormat: time.RFC3339Nano,
			IP:              "ip",
			Fields: map[string]request.FieldType{
				"text": request.FieldString, "count": request.FieldInt, "ratio": request.FieldFloat,
				"enabled": request.FieldBool, "address": request.FieldIP, "when": request.FieldDateTime,
			},
		},
	}
	compiled, err := CompileYAML09Source("sys", definitions)
	if err != nil {
		t.Fatal(err)
	}
	line := "2025-01-02T03:04:05.123456789Z 192.0.2.9 |0|1.25|false|2001:db8::1|2025-01-02T03:04:05Z"
	event, err := compiled.ParseRecord(line, YAML09ParseContext{})
	if err != nil {
		t.Fatal(err)
	}
	if event.Raw != line || event.SourceID != "sys" || event.ParserID != "record" || event.Timestamp.Nanosecond() != 123456789 {
		t.Fatalf("unexpected event metadata: %#v", event)
	}
	if event.IP == nil || *event.IP != netip.MustParseAddr("192.0.2.9") {
		t.Fatalf("unexpected IP: %v", event.IP)
	}
	checks := map[string]any{
		"text": "", "count": int64(0), "ratio": float64(1.25), "enabled": false,
		"address": netip.MustParseAddr("2001:db8::1"), "when": time.Date(2025, 1, 2, 3, 4, 5, 0, time.UTC),
	}
	for name, want := range checks {
		field, ok := event.Fields[name]
		if !ok || field.Value != want {
			t.Errorf("field %q = %#v, present=%v; want %#v", name, field.Value, ok, want)
		}
	}
}

func TestYAML09SourceParserOptionalCaptureAndEmptyCapture(t *testing.T) {
	compiled, err := CompileYAML09Source("src", map[string]YAML09EventDefinition{
		"optional": {Match: `^(?P<timestamp>[^ ]+)(?: (?P<note>.*))?$`, TimestampFormat: time.RFC3339, Fields: map[string]request.FieldType{"note": request.FieldString}},
	})
	if err != nil {
		t.Fatal(err)
	}
	missing, err := compiled.ParseRecord("2025-01-01T00:00:00Z", YAML09ParseContext{})
	if err != nil {
		t.Fatal(err)
	}
	if _, exists := missing.Fields["note"]; exists {
		t.Fatal("unmatched optional capture should be absent")
	}
	empty, err := compiled.ParseRecord("2025-01-01T00:00:00Z ", YAML09ParseContext{})
	if err != nil {
		t.Fatal(err)
	}
	field, exists := empty.Fields["note"]
	if !exists || field.Value != "" {
		t.Fatalf("matched empty capture should be present, got %#v", empty.Fields)
	}
}

func TestYAML09SourceParserNoMatchAmbiguousAndInvalidValues(t *testing.T) {
	t.Run("no match is ignored", func(t *testing.T) {
		compiled, err := CompileYAML09Source("src", map[string]YAML09EventDefinition{
			"one": {Match: `^(?P<timestamp>\d{4}-.*)$`, TimestampFormat: time.RFC3339},
		})
		if err != nil {
			t.Fatal(err)
		}
		_, err = compiled.ParseRecord("not a date", YAML09ParseContext{})
		if !errors.Is(err, ErrIgnored) {
			t.Fatalf("expected ignored record, got %v", err)
		}
	})
	t.Run("ambiguity is explicit and deterministic", func(t *testing.T) {
		compiled, err := CompileYAML09Source("src", map[string]YAML09EventDefinition{
			"zeta":  {Match: `^(?P<timestamp>.*)$`, TimestampFormat: time.RFC3339},
			"alpha": {Match: `^(?P<timestamp>.*)$`, TimestampFormat: time.RFC3339},
		})
		if err != nil {
			t.Fatal(err)
		}
		_, err = compiled.ParseRecord("2025-01-01T00:00:00Z", YAML09ParseContext{})
		if err == nil || err.Error() != `ambiguous YAML 0.9 record matches events "alpha" and "zeta"` {
			t.Fatalf("unexpected ambiguity error: %v", err)
		}
	})
	t.Run("invalid typed field and IP fail", func(t *testing.T) {
		for _, tc := range []struct {
			name       string
			definition YAML09EventDefinition
			line       string
		}{
			{"integer", YAML09EventDefinition{Match: `^(?P<timestamp>[^ ]+) (?P<count>.*)$`, TimestampFormat: time.RFC3339, Fields: map[string]request.FieldType{"count": request.FieldInt}}, "2025-01-01T00:00:00Z nope"},
			{"ip", YAML09EventDefinition{Match: `^(?P<timestamp>[^ ]+) (?P<address>.*)$`, TimestampFormat: time.RFC3339, IP: "address"}, "2025-01-01T00:00:00Z invalid"},
		} {
			t.Run(tc.name, func(t *testing.T) {
				compiled, err := CompileYAML09Source("src", map[string]YAML09EventDefinition{"event": tc.definition})
				if err != nil {
					t.Fatal(err)
				}
				if _, err := compiled.ParseRecord(tc.line, YAML09ParseContext{}); err == nil {
					t.Fatal("expected parse error")
				}
			})
		}
	})
}

func TestYAML09SourceParserFansOutDeterministicallyAndSkipsInvalidSibling(t *testing.T) {
	compiled, err := CompileYAML09Source("src", map[string]YAML09EventDefinition{
		"zeta": {
			Match:           `^(?P<timestamp>[^ ]+) (?P<ip>[^ ]+) (?P<value>.+)$`,
			TimestampFormat: time.RFC3339Nano, IP: "ip",
			Fields: map[string]request.FieldType{"value": request.FieldString},
		},
		"alpha": {
			Match:           `^(?P<timestamp>[^ ]+) (?P<addr>[^ ]+) (?P<value>.+)$`,
			TimestampFormat: time.RFC3339Nano, IP: "addr",
			Fields: map[string]request.FieldType{"value": request.FieldString},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	line := "2025-01-01T00:00:00Z invalid /path"
	parsed := compiled.ParseRecords(line, YAML09ParseContext{})
	if !parsed.Matched || len(parsed.Events) != 0 || len(parsed.Errors) != 2 {
		t.Fatalf("all-invalid fan-out result = %+v", parsed)
	}
	if got := parsed.Errors[0].Error(); !strings.Contains(got, `event "alpha"`) {
		t.Fatalf("first parse error = %v, want sorted alpha event", parsed.Errors[0])
	}
	validSiblingParser, err := CompileYAML09Source("src", map[string]YAML09EventDefinition{
		"invalid_ip": {Match: `^(?P<timestamp>[^ ]+) (?P<ip>[^ ]+) (?P<value>.+)$`, TimestampFormat: time.RFC3339Nano, IP: "ip"},
		"sibling":    {Match: `^(?P<timestamp>[^ ]+) (?P<address>[^ ]+) (?P<value>.+)$`, TimestampFormat: time.RFC3339Nano},
	})
	if err != nil {
		t.Fatal(err)
	}
	validSibling := validSiblingParser.ParseRecords("2025-01-01T00:00:00Z invalid /ok", YAML09ParseContext{})
	if !validSibling.Matched || len(validSibling.Events) != 1 || validSibling.Events[0].ParserID != "sibling" || len(validSibling.Errors) != 1 {
		t.Fatalf("invalid event discarded valid sibling: %+v", validSibling)
	}

	compiled, err = CompileYAML09Source("src", map[string]YAML09EventDefinition{
		"beta":  {Match: `^(?P<timestamp>[^ ]+) (?P<ip>[^ ]+) (?P<value>.+)$`, TimestampFormat: time.RFC3339Nano, IP: "ip"},
		"alpha": {Match: `^(?P<timestamp>[^ ]+) (?P<address>[^ ]+) (?P<value>.+)$`, TimestampFormat: time.RFC3339Nano, IP: "address"},
	})
	if err != nil {
		t.Fatal(err)
	}
	parsed = compiled.ParseRecords("2025-01-01T00:00:00Z 192.0.2.10 /ok", YAML09ParseContext{})
	if !parsed.Matched || len(parsed.Events) != 2 || len(parsed.Errors) != 0 {
		t.Fatalf("valid fan-out result = %+v", parsed)
	}
	if parsed.Events[0].ParserID != "alpha" || parsed.Events[1].ParserID != "beta" {
		t.Fatalf("event order = %q,%q, want alpha,beta", parsed.Events[0].ParserID, parsed.Events[1].ParserID)
	}
	if parsed.Events[0].Raw != parsed.Events[1].Raw || parsed.Events[0].IP == nil || parsed.Events[1].IP == nil {
		t.Fatalf("fan-out events lost raw/IP: %+v", parsed.Events)
	}
}

func TestYAML09SourceParserExactUnixMillisAndHistoricalContext(t *testing.T) {
	t.Run("exact decimal milliseconds", func(t *testing.T) {
		compiled, err := CompileYAML09Source("src", map[string]YAML09EventDefinition{
			"event": {Match: `^(?P<timestamp>[^ ]+)$`, TimestampFormat: "unix_msec"},
		})
		if err != nil {
			t.Fatal(err)
		}
		event, err := compiled.ParseRecord("1700000000.123", YAML09ParseContext{})
		if err != nil {
			t.Fatal(err)
		}
		if got := event.Timestamp.UnixMilli(); got != 1700000000123 {
			t.Fatalf("UnixMilli() = %d", got)
		}
		if _, err := compiled.ParseRecord("9223372036854775.808", YAML09ParseContext{}); err == nil {
			t.Fatal("positive Unix-millisecond overflow should fail")
		}
		negativeBoundary, err := compiled.ParseRecord("-9223372036854775.808", YAML09ParseContext{})
		if err != nil || negativeBoundary.Timestamp.UnixMilli() != -9223372036854775808 {
			t.Fatalf("minimum Unix milliseconds = %v, error=%v", negativeBoundary.Timestamp, err)
		}
	})
	t.Run("year and timezone require explicit context", func(t *testing.T) {
		definition := map[string]YAML09EventDefinition{
			"event": {Match: `^(?P<timestamp>.+)$`, TimestampFormat: "Jan _2 15:04:05"},
		}
		compiled, err := CompileYAML09Source("src", definition)
		if err != nil {
			t.Fatal(err)
		}
		event, err := compiled.ParseRecord("Jan  2 03:04:05", YAML09ParseContext{Year: 2025, Location: time.UTC})
		if err != nil || event.Timestamp.Year() != 2025 {
			t.Fatalf("historical timestamp = %v, error=%v", event.Timestamp, err)
		}
		withoutContext, err := CompileYAML09Source("src", definition)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := withoutContext.ParseRecord("Jan  2 03:04:05", YAML09ParseContext{}); err == nil {
			t.Fatal("timestamp without explicit context should fail")
		}
	})
	t.Run("known syslog layout uses supplied historical context", func(t *testing.T) {
		compiled, err := CompileYAML09Source("src", map[string]YAML09EventDefinition{
			"event": {Match: `^(?P<timestamp>.+)$`},
		})
		if err != nil {
			t.Fatal(err)
		}
		event, err := compiled.ParseRecord("Jan  2 03:04:05", YAML09ParseContext{Year: 2025, Location: time.FixedZone("UTC+3", 3*60*60)})
		if err != nil || event.Timestamp.Year() != 2025 || event.Timestamp.Location().String() != "UTC+3" {
			t.Fatalf("syslog timestamp = %v, error=%v", event.Timestamp, err)
		}
	})
}

func TestYAML09NginxParityWith08GoldenCases(t *testing.T) {
	customLegacy, err := New(FormatNginxCustom, `log_format golden '$remote_addr|$time_iso8601|"$request"|$status|$body_bytes_sent|"$http_user_agent"|$logban_response_origin';`)
	if err != nil {
		t.Fatal(err)
	}
	cases := []struct {
		name       string
		line       string
		legacy     Parser
		definition YAML09EventDefinition
	}{
		{
			name:   "combined golden",
			line:   `198.51.100.8 - - [16/Dec/2026:09:10:11 +0700] "GET /search?q=two+words&tag=a%2Fb HTTP/1.1" 404 731 "-" "golden-agent/1.0" "0.125" "example.test"`,
			legacy: nginxCombinedParser{},
			definition: YAML09EventDefinition{
				Match:           `^(?P<ip>\S+) - - \[(?P<timestamp>[^\]]+)\] "(?P<method>\S+) (?P<path>[^? ]+)(?:\?(?P<query>[^ ]*))? (?P<protocol>[^"]+)" (?P<status>\d{3}) (?P<bytes>\d+) "(?:[^"\\]|\\.)*" "(?P<user_agent>(?:[^"\\]|\\.)*)"(?: .*)?$`,
				TimestampFormat: "02/Jan/2006:15:04:05 -0700", IP: "ip",
				Fields: map[string]request.FieldType{
					"method": request.FieldString, "path": request.FieldString, "query": request.FieldString,
					"protocol": request.FieldString, "status": request.FieldInt, "bytes": request.FieldInt,
					"user_agent": request.FieldString,
				},
			},
		},
		{
			name:   "custom golden fractional timestamp",
			line:   `203.0.113.42|2026-12-15T03:04:05.123456789-05:00|"POST /api/items?limit=2 HTTP/2.0"|503|2048|"custom-agent"|application`,
			legacy: customLegacy,
			definition: YAML09EventDefinition{
				Match:           `^(?P<ip>[^|]+)\|(?P<timestamp>[^|]+)\|"(?P<method>\S+) (?P<path>[^? ]+)(?:\?(?P<query>[^ ]*))? (?P<protocol>[^"]+)"\|(?P<status>\d+)\|(?P<bytes>\d+)\|"(?P<user_agent>[^"]*)"\|(?P<response_origin>[^|]+)$`,
				TimestampFormat: time.RFC3339Nano, IP: "ip",
				Fields: map[string]request.FieldType{
					"method": request.FieldString, "path": request.FieldString, "query": request.FieldString,
					"protocol": request.FieldString, "status": request.FieldInt, "bytes": request.FieldInt,
					"user_agent": request.FieldString, "response_origin": request.FieldString,
				},
			},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			yamlParser, compileErr := CompileYAML09Source("nginx", map[string]YAML09EventDefinition{"golden": tc.definition})
			if compileErr != nil {
				t.Fatal(compileErr)
			}
			got, parseErr := yamlParser.ParseRecord(tc.line, YAML09ParseContext{})
			if parseErr != nil {
				t.Fatal(parseErr)
			}
			want, parseErr := tc.legacy.Parse(tc.line)
			if parseErr != nil {
				t.Fatal(parseErr)
			}
			if got.Raw != tc.line {
				t.Errorf("raw = %q, want exact input", got.Raw)
			}
			if !got.Timestamp.Equal(want.Timestamp) || got.Timestamp.Nanosecond() != want.Timestamp.Nanosecond() {
				t.Errorf("timestamp = %s, legacy = %s", got.Timestamp.Format(time.RFC3339Nano), want.Timestamp.Format(time.RFC3339Nano))
			}
			if got.IP == nil || *got.IP != want.IP {
				t.Errorf("IP = %v, legacy = %v", got.IP, want.IP)
			}
			parity := map[string]any{
				"method": want.Method, "path": want.Path, "query": want.RawQuery, "protocol": want.Protocol,
				"status": int64(want.Status), "user_agent": want.UserAgent,
			}
			if want.ResponseBytes != nil {
				parity["bytes"] = *want.ResponseBytes
			}
			if tc.name == "custom golden fractional timestamp" {
				parity["response_origin"] = want.ResponseOrigin
			}
			for name, expected := range parity {
				field, exists := got.Fields[name]
				if !exists || field.Value != expected {
					t.Errorf("field %q = %#v, present=%v; legacy = %#v", name, field.Value, exists, expected)
				}
			}
		})
	}
}

func TestCompileYAML09SourceRejectsReservedFields(t *testing.T) {
	cases := []struct {
		name  string
		ip    string
		field string
	}{
		{name: "timestamp", field: "timestamp"},
		{name: "ip without configured address", field: "ip"},
		{name: "configured address duplicate", ip: "address", field: "address"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := CompileYAML09Source("src", map[string]YAML09EventDefinition{
				"event": {
					Match:  `^(?P<timestamp>[^ ]+)(?: (?P<ip>[^ ]+))?(?: (?P<address>[^ ]+))?$`,
					IP:     tc.ip,
					Fields: map[string]request.FieldType{tc.field: request.FieldString},
				},
			})
			if err == nil {
				t.Fatalf("reserved field %q should be rejected", tc.field)
			}
		})
	}
}

func TestYAML09JournalTrustAndFanout(t *testing.T) {
	compiled, err := CompileYAML09JournalSource("auth", map[string]YAML09EventDefinition{
		"bad_ip":  {Match: `^Denied (?P<ip>[^ ]+)$`, IP: "ip"},
		"message": {Match: `^Denied (?P<detail>[^ ]+)$`, Fields: map[string]request.FieldType{"detail": request.FieldString}},
	}, YAML09JournalTrust{UID: "0", Units: []string{"sshd.service"}, Commands: []string{"sshd"}})
	if err != nil {
		t.Fatal(err)
	}
	message := "Denied not-an-ip"
	parsed := compiled.ParseJournalRecords(JournalRecord{
		Timestamp: "1700000000123456", Cursor: "cursor-value", UID: "0", Unit: "sshd.service", Command: "sshd", Message: message,
	}, YAML09ParseContext{})
	if !parsed.Matched || len(parsed.Errors) != 1 || len(parsed.Events) != 1 {
		t.Fatalf("fanout result = %+v", parsed)
	}
	event := parsed.Events[0]
	if event.ParserID != "message" || event.Timestamp.UnixMicro() != 1700000000123456 || event.Raw != message || event.IP != nil {
		t.Fatalf("event = %+v", event)
	}
	if event.Fields["detail"].Value != "not-an-ip" {
		t.Fatalf("fields = %+v", event.Fields)
	}
	for _, record := range []JournalRecord{
		{Timestamp: "1700000000123456", UID: "1000", Unit: "sshd.service", Command: "sshd", Message: message},
		{Timestamp: "1700000000123456", UID: "0", Unit: "other.service", Command: "sshd", Message: message},
		{Timestamp: "1700000000123456", UID: "0", Unit: "sshd.service", Command: "logger", Message: message},
		{Timestamp: "1700000000123456", UID: "0", Unit: "sshd.service", Command: "sshd", Message: message, Cursor: ""},
	} {
		result := compiled.ParseJournalRecords(record, YAML09ParseContext{})
		if result.Matched || len(result.Events) != 0 {
			t.Fatalf("untrusted record accepted: %+v", result)
		}
	}
}
