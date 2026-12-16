package parser

import (
	"net/netip"
	"testing"
	"time"
)

// TestNginx08GoldenEvents records representative parser output before the 0.9
// event model changes the parser contract.
func TestNginx08GoldenEvents(t *testing.T) {
	custom, err := New(FormatNginxCustom, `log_format golden '$remote_addr|$time_iso8601|"$request"|$status|$body_bytes_sent|"$http_user_agent"|$logban_response_origin';`)
	if err != nil {
		t.Fatal(err)
	}

	cases := []struct {
		name       string
		parser     Parser
		line       string
		wantTime   time.Time
		wantIP     netip.Addr
		method     string
		path       string
		rawQuery   string
		queryValue string
		queryKey   string
		protocol   string
		status     int
		userAgent  string
		origin     string
		bytes      int64
	}{
		{
			name:       "combined",
			parser:     nginxCombinedParser{},
			line:       `198.51.100.8 - - [16/Dec/2026:09:10:11 +0700] "GET /search?q=two+words&tag=a%2Fb HTTP/1.1" 404 731 "-" "golden-agent/1.0" "0.125" "example.test"`,
			wantTime:   time.Date(2026, 12, 16, 9, 10, 11, 0, time.FixedZone("+0700", 7*60*60)),
			wantIP:     netip.MustParseAddr("198.51.100.8"),
			method:     "GET",
			path:       "/search",
			rawQuery:   "q=two+words&tag=a%2Fb",
			queryKey:   "q",
			queryValue: "two words",
			protocol:   "HTTP/1.1",
			status:     404,
			userAgent:  "golden-agent/1.0",
			bytes:      731,
		},
		{
			name:       "custom",
			parser:     custom,
			line:       `203.0.113.42|2026-12-15T03:04:05.123456789-05:00|"POST /api/items?limit=2 HTTP/2.0"|503|2048|"custom-agent"|application`,
			wantTime:   time.Date(2026, 12, 15, 3, 4, 5, 123456789, time.FixedZone("-0500", -5*60*60)),
			wantIP:     netip.MustParseAddr("203.0.113.42"),
			method:     "POST",
			path:       "/api/items",
			rawQuery:   "limit=2",
			queryKey:   "limit",
			queryValue: "2",
			protocol:   "HTTP/2.0",
			status:     503,
			userAgent:  "custom-agent",
			origin:     "application",
			bytes:      2048,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			event, err := tc.parser.Parse(tc.line)
			if err != nil {
				t.Fatal(err)
			}
			if !event.Timestamp.Equal(tc.wantTime) || event.Timestamp.Nanosecond() != tc.wantTime.Nanosecond() {
				t.Errorf("timestamp = %s, want %s", event.Timestamp.Format(time.RFC3339Nano), tc.wantTime.Format(time.RFC3339Nano))
			}
			if event.IP != tc.wantIP {
				t.Errorf("IP = %s, want %s", event.IP, tc.wantIP)
			}
			if event.Method != tc.method || event.Path != tc.path || event.RawQuery != tc.rawQuery || event.Protocol != tc.protocol {
				t.Errorf("HTTP target = method %q path %q raw_query %q protocol %q", event.Method, event.Path, event.RawQuery, event.Protocol)
			}
			if got := event.Query.Get(tc.queryKey); got != tc.queryValue {
				t.Errorf("query[%q] = %q, want %q", tc.queryKey, got, tc.queryValue)
			}
			if event.Status != tc.status || event.UserAgent != tc.userAgent || event.ResponseOrigin != tc.origin {
				t.Errorf("HTTP metadata = status %d user_agent %q response_origin %q", event.Status, event.UserAgent, event.ResponseOrigin)
			}
			if event.ResponseBytes == nil || *event.ResponseBytes != tc.bytes {
				t.Errorf("response bytes = %v, want %d", event.ResponseBytes, tc.bytes)
			}
		})
	}
}

func TestNginx08GoldenMalformedLineIsRejected(t *testing.T) {
	custom, err := New(FormatNginxCustom, `log_format golden '$remote_addr [$time_local] "$request" $status';`)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name   string
		parser Parser
	}{
		{name: "combined", parser: nginxCombinedParser{}},
		{name: "custom", parser: custom},
	} {
		name, parser := tc.name, tc.parser
		t.Run(name, func(t *testing.T) {
			if _, err := parser.Parse(`not a valid nginx access record`); err == nil {
				t.Fatal("malformed line was accepted")
			}
		})
	}
}

func TestNginx08GoldenCustomTimestampAndOptionalFields(t *testing.T) {
	cases := []struct {
		name         string
		format       string
		line         string
		wantTime     time.Time
		wantIP       string
		wantPath     string
		wantQuery    string
		wantStatus   int
		wantBytes    *int64
		wantRTMillis *int64
	}{
		{
			name:         "msec exact fraction",
			format:       `$remote_addr $msec $request_method $uri $status $bytes_sent $request_time`,
			line:         `192.0.2.7 1700000000.125 GET /metrics 200 17 0.0035`,
			wantTime:     time.Unix(1700000000, 125000000).UTC(),
			wantIP:       "192.0.2.7",
			wantPath:     "/metrics",
			wantStatus:   200,
			wantBytes:    int64Pointer(17),
			wantRTMillis: int64Pointer(4),
		},
		{
			name:       "time local missing bytes and response time",
			format:     `$remote_addr [$time_local] "$request" $status $body_bytes_sent $request_time`,
			line:       `198.51.100.9 [16/Dec/2026:09:10:11 +0700] "GET /empty?q= HTTP/1.1" 204 - -`,
			wantTime:   time.Date(2026, 12, 16, 9, 10, 11, 0, time.FixedZone("+0700", 7*60*60)),
			wantIP:     "198.51.100.9",
			wantPath:   "/empty",
			wantQuery:  "q=",
			wantStatus: 204,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			configured, err := New(FormatNginxCustom, `log_format golden '`+tc.format+`';`)
			if err != nil {
				t.Fatal(err)
			}
			event, err := configured.Parse(tc.line)
			if err != nil {
				t.Fatal(err)
			}
			if !event.Timestamp.Equal(tc.wantTime) || event.Timestamp.Nanosecond() != tc.wantTime.Nanosecond() {
				t.Errorf("timestamp = %s, want %s", event.Timestamp.Format(time.RFC3339Nano), tc.wantTime.Format(time.RFC3339Nano))
			}
			if event.IP.String() != tc.wantIP || event.Path != tc.wantPath || event.RawQuery != tc.wantQuery || event.Status != tc.wantStatus {
				t.Errorf("event IP=%q path=%q query=%q status=%d", event.IP, event.Path, event.RawQuery, event.Status)
			}
			if !sameOptionalInt64(event.ResponseBytes, tc.wantBytes) {
				t.Errorf("response bytes = %v, want %v", event.ResponseBytes, tc.wantBytes)
			}
			if !sameOptionalInt64(event.ResponseTimeMillis, tc.wantRTMillis) {
				t.Errorf("response time ms = %v, want %v", event.ResponseTimeMillis, tc.wantRTMillis)
			}
		})
	}
}

func TestNginx08GoldenRejectsInvalidRequiredValues(t *testing.T) {
	configured, err := New(FormatNginxCustom, `log_format golden '$remote_addr [$time_local] "$request" $status $body_bytes_sent';`)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name string
		line string
	}{
		{name: "invalid client IP", line: `not-an-ip [16/Dec/2026:09:10:11 +0000] "GET / HTTP/1.1" 200 1`},
		{name: "invalid timestamp", line: `192.0.2.1 [not-a-time] "GET / HTTP/1.1" 200 1`},
		{name: "invalid request target", line: `192.0.2.1 [16/Dec/2026:09:10:11 +0000] "GET relative HTTP/1.1" 200 1`},
		{name: "invalid status", line: `192.0.2.1 [16/Dec/2026:09:10:11 +0000] "GET / HTTP/1.1" nope 1`},
		{name: "invalid bytes", line: `192.0.2.1 [16/Dec/2026:09:10:11 +0000] "GET / HTTP/1.1" 200 unknown`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := configured.Parse(tc.line); err == nil {
				t.Fatal("invalid required value was accepted")
			}
		})
	}
}

func int64Pointer(value int64) *int64 { return &value }

func sameOptionalInt64(left, right *int64) bool {
	if left == nil || right == nil {
		return left == nil && right == nil
	}
	return *left == *right
}
