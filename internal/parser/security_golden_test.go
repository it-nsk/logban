package parser

import (
	"encoding/json"
	"errors"
	"net/netip"
	"os"
	"testing"
	"time"
)

type securityGoldenEvent struct {
	Name      string `json:"name"`
	Format    string `json:"format"`
	Line      string `json:"line"`
	Timestamp string `json:"timestamp"`
	IP        string `json:"ip"`
	Method    string `json:"method"`
	Path      string `json:"path"`
	Protocol  string `json:"protocol"`
	Status    int    `json:"status"`
}

// TestSecurity08GoldenEvents freezes the representative 0.8 security parser
// records used by history import and live rule matching.
func TestSecurity08GoldenEvents(t *testing.T) {
	fixture, err := os.ReadFile("testdata/v08_security_events.json")
	if err != nil {
		t.Fatal(err)
	}
	var cases []securityGoldenEvent
	if err := json.Unmarshal(fixture, &cases); err != nil {
		t.Fatal(err)
	}
	if len(cases) != 4 {
		t.Fatalf("fixture contains %d events, want 4", len(cases))
	}

	location := time.FixedZone("golden/+0700", 7*60*60)
	for _, tc := range cases {
		t.Run(tc.Name, func(t *testing.T) {
			parser, err := NewHistorical(tc.Format, "", HistoricalOptions{Location: location, SyslogYear: 2026})
			if err != nil {
				t.Fatal(err)
			}
			event, err := parser.Parse(tc.Line)
			if err != nil {
				t.Fatal(err)
			}
			wantTime, err := time.Parse(time.RFC3339Nano, tc.Timestamp)
			if err != nil {
				t.Fatal(err)
			}
			wantIP, err := netip.ParseAddr(tc.IP)
			if err != nil {
				t.Fatal(err)
			}
			if !event.Timestamp.Equal(wantTime) || event.Timestamp.Nanosecond() != wantTime.Nanosecond() {
				t.Errorf("timestamp = %s, want %s", event.Timestamp.Format(time.RFC3339Nano), wantTime.Format(time.RFC3339Nano))
			}
			if event.IP != wantIP {
				t.Errorf("IP = %s, want %s", event.IP, wantIP)
			}
			if event.Method != tc.Method || event.Path != tc.Path || event.Protocol != tc.Protocol || event.Status != tc.Status {
				t.Errorf("security fields = method %q path %q protocol %q status %d", event.Method, event.Path, event.Protocol, event.Status)
			}
			if event.UserAgent != tc.Line {
				t.Errorf("legacy raw security line = %q, want %q", event.UserAgent, tc.Line)
			}
			if event.ResponseBytes != nil || event.ResponseTimeMillis != nil || event.ResponseOrigin != "" {
				t.Errorf("non-HTTP details = bytes %v response_time %v origin %q", event.ResponseBytes, event.ResponseTimeMillis, event.ResponseOrigin)
			}
		})
	}
}

func TestSecurity08GoldenIgnoredVersusMalformed(t *testing.T) {
	location := time.FixedZone("golden/+0700", 7*60*60)
	ssh, err := NewHistorical(FormatSyslogSSHD, "", HistoricalOptions{Location: location, SyslogYear: 2026})
	if err != nil {
		t.Fatal(err)
	}
	netfilter, err := NewHistorical(FormatNetfilterLog, "", HistoricalOptions{Location: location, SyslogYear: 2026})
	if err != nil {
		t.Fatal(err)
	}
	nginxError, err := NewHistorical(FormatNginxError, "", HistoricalOptions{Location: location})
	if err != nil {
		t.Fatal(err)
	}

	cases := []struct {
		name        string
		parser      Parser
		line        string
		wantIgnored bool
		wantError   bool
	}{
		{
			name:        "successful SSH login is ignored",
			parser:      ssh,
			line:        "Dec 16 09:10:20 host sshd[820]: Accepted password for demo from 203.0.113.20 port 50230 ssh2",
			wantIgnored: true,
		},
		{
			name:        "unrelated SSH daemon line is ignored",
			parser:      ssh,
			line:        "Dec 16 09:10:21 host systemd[1]: Started OpenSSH server",
			wantIgnored: true,
		},
		{
			name:      "failure without remote IP is malformed",
			parser:    ssh,
			line:      "Dec 16 09:10:22 host sshd[821]: Failed password for demo port 50231 ssh2",
			wantError: true,
		},
		{
			name:      "failure with bad timestamp is malformed",
			parser:    ssh,
			line:      "Dec 99 09:10:22 host sshd[822]: Failed password for demo from 203.0.113.22 port 50232 ssh2",
			wantError: true,
		},
		{
			name:        "non-firewall kernel line is ignored",
			parser:      netfilter,
			line:        "Dec 16 09:10:23 host kernel: device eth0 link is up",
			wantIgnored: true,
		},
		{
			name:      "partial firewall fields are malformed",
			parser:    netfilter,
			line:      "Dec 16 09:10:24 host kernel: SRC=192.0.2.24 PROTO=TCP",
			wantError: true,
		},
		{
			name:      "nginx error with invalid timestamp is malformed",
			parser:    nginxError,
			line:      "2026/99/99 09:10:25 [error] 1#1: client: 192.0.2.25",
			wantError: true,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := tc.parser.Parse(tc.line)
			if tc.wantIgnored {
				if !errors.Is(err, ErrIgnored) {
					t.Fatalf("error = %v, want ErrIgnored", err)
				}
				return
			}
			if tc.wantError && (err == nil || errors.Is(err, ErrIgnored)) {
				t.Fatalf("error = %v, want malformed record error", err)
			}
		})
	}
}

func TestSecurity08GoldenTimestampFormatsAndHistoricalContext(t *testing.T) {
	location := time.FixedZone("golden/-0400", -4*60*60)
	parser, err := NewHistorical(FormatSyslogSSHD, "", HistoricalOptions{Location: location, SyslogYear: 2026})
	if err != nil {
		t.Fatal(err)
	}
	cases := []struct {
		name string
		line string
		want string
	}{
		{
			name: "syslog month day uses explicit year and timezone",
			line: "Dec 16 09:10:26 host sshd[826]: Failed publickey for demo from 198.51.100.26 port 50236 ssh2",
			want: "2026-12-16T09:10:26-04:00",
		},
		{
			name: "ISO timestamp retains nanoseconds and offset",
			line: "2026-12-16T09:10:27.123456789+03:30 host sshd[827]: Failed publickey for demo from 198.51.100.27 port 50237 ssh2",
			want: "2026-12-16T09:10:27.123456789+03:30",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			event, err := parser.Parse(tc.line)
			if err != nil {
				t.Fatal(err)
			}
			want, err := time.Parse(time.RFC3339Nano, tc.want)
			if err != nil {
				t.Fatal(err)
			}
			if !event.Timestamp.Equal(want) || event.Timestamp.Nanosecond() != want.Nanosecond() {
				t.Errorf("timestamp = %s, want %s", event.Timestamp.Format(time.RFC3339Nano), want.Format(time.RFC3339Nano))
			}
		})
	}
}
