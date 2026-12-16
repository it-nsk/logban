package parser

import (
	"encoding/json"
	"net/netip"
	"os"
	"testing"
	"time"

	"github.com/it-nsk/logban/internal/request"
)

func TestYAML09SecurityParityWith08Goldens(t *testing.T) {
	fixture, err := os.ReadFile("testdata/v08_security_events.json")
	if err != nil {
		t.Fatal(err)
	}
	var cases []securityGoldenEvent
	if err := json.Unmarshal(fixture, &cases); err != nil {
		t.Fatal(err)
	}
	location := time.FixedZone("golden/+0700", 7*60*60)
	parsers := map[string]*YAML09SourceParser{}
	compile := func(sourceID string, definitions map[string]YAML09EventDefinition) {
		t.Helper()
		compiled, compileErr := CompileYAML09Source(sourceID, definitions)
		if compileErr != nil {
			t.Fatal(compileErr)
		}
		parsers[sourceID] = compiled
	}
	compile("nginx_error_source", map[string]YAML09EventDefinition{
		"nginx_error_auth_failure": {
			Match:           `^(?P<timestamp>\d{4}/\d{2}/\d{2} \d{2}:\d{2}:\d{2}) \[error\].*?(?P<reason>password mismatch), client: (?P<ip>[0-9a-fA-F:.]+),.*$`,
			TimestampFormat: "2006/01/02 15:04:05", IP: "ip",
			Fields: map[string]request.FieldType{"reason": request.FieldString},
		},
	})
	compile("ssh_source", map[string]YAML09EventDefinition{
		"ssh_failed_password": {
			Match:           `^(?P<timestamp>[A-Z][a-z]{2}\s+[ 0-9][0-9] \d{2}:\d{2}:\d{2}) host sshd\[\d+\]: (?P<reason>Failed password) for (?P<user>\S+) from (?P<ip>[0-9a-fA-F:.]+) port (?P<port>\d+) ssh2$`,
			TimestampFormat: "Jan _2 15:04:05", IP: "ip",
			Fields: map[string]request.FieldType{
				"reason": request.FieldString, "user": request.FieldString, "port": request.FieldInt,
			},
		},
		"ssh_invalid_user": {
			Match:           `^(?P<timestamp>[A-Z][a-z]{2}\s+[ 0-9][0-9] \d{2}:\d{2}:\d{2}) host sshd-session\[\d+\]: (?P<reason>Invalid user) (?P<user>\S+) from (?P<ip>[0-9a-fA-F:.]+) port (?P<port>\d+)$`,
			TimestampFormat: "Jan _2 15:04:05", IP: "ip",
			Fields: map[string]request.FieldType{
				"reason": request.FieldString, "user": request.FieldString, "port": request.FieldInt,
			},
		},
	})
	compile("netfilter_source", map[string]YAML09EventDefinition{
		"netfilter_block": {
			Match:           `^(?P<timestamp>[A-Z][a-z]{2}\s+[ 0-9][0-9] \d{2}:\d{2}:\d{2}) host kernel: .*?SRC=(?P<ip>[0-9a-fA-F:.]+).*?PROTO=(?P<protocol>[A-Za-z0-9]+).*?DPT=(?P<destination_port>\d+)$`,
			TimestampFormat: "Jan _2 15:04:05", IP: "ip",
			Fields: map[string]request.FieldType{
				"protocol": request.FieldString, "destination_port": request.FieldInt,
			},
		},
	})

	for _, tc := range cases {
		var sourceID, parserID string
		var wantFields map[string]any
		switch tc.Name {
		case "nginx error authentication failure":
			sourceID, parserID = "nginx_error_source", "nginx_error_auth_failure"
			wantFields = map[string]any{"reason": "password mismatch"}
		case "ssh failed password":
			sourceID, parserID = "ssh_source", "ssh_failed_password"
			wantFields = map[string]any{"reason": "Failed password", "user": "demo", "port": int64(50221)}
		case "ssh invalid user":
			sourceID, parserID = "ssh_source", "ssh_invalid_user"
			wantFields = map[string]any{"reason": "Invalid user", "user": "guest", "port": int64(50222)}
		case "netfilter destination port":
			sourceID, parserID = "netfilter_source", "netfilter_block"
			wantFields = map[string]any{"protocol": "TCP", "destination_port": int64(443)}
		default:
			t.Fatalf("unhandled fixture case %q", tc.Name)
		}
		t.Run(tc.Name, func(t *testing.T) {
			event, parseErr := parsers[sourceID].ParseRecord(tc.Line, YAML09ParseContext{Location: location, Year: 2026})
			if parseErr != nil {
				t.Fatal(parseErr)
			}
			wantTime, parseErr := time.Parse(time.RFC3339Nano, tc.Timestamp)
			if parseErr != nil {
				t.Fatal(parseErr)
			}
			wantIP, parseErr := netip.ParseAddr(tc.IP)
			if parseErr != nil {
				t.Fatal(parseErr)
			}
			if event.SourceID != sourceID || event.ParserID != parserID || event.Raw != tc.Line {
				t.Errorf("metadata source=%q parser=%q raw=%q", event.SourceID, event.ParserID, event.Raw)
			}
			if !event.Timestamp.Equal(wantTime) || event.Timestamp.Nanosecond() != wantTime.Nanosecond() {
				t.Errorf("timestamp = %s, want %s", event.Timestamp.Format(time.RFC3339Nano), wantTime.Format(time.RFC3339Nano))
			}
			if event.IP == nil || *event.IP != wantIP {
				t.Errorf("IP = %v, want %s", event.IP, wantIP)
			}
			for name, want := range wantFields {
				field, exists := event.Fields[name]
				if !exists || field.Value != want {
					t.Errorf("security field %q = %#v, present=%v; want %#v", name, field.Value, exists, want)
				}
			}
			for _, pseudoHTTP := range []string{"method", "path", "status", "user_agent", "bytes", "response_time_ms", "response_origin"} {
				if _, exists := event.Fields[pseudoHTTP]; exists {
					t.Errorf("security event has pseudo-HTTP field %q", pseudoHTTP)
				}
			}
		})
	}
}
