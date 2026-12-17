package parser

import (
	"testing"
	"time"

	"github.com/it-nsk/logban/internal/request"
)

// These fixtures pin the production candidate's source shapes without using
// production paths or touching a live log/firewall.
func TestYAML09CandidatePatterns(t *testing.T) {
	compile := func(id string, def YAML09EventDefinition) *YAML09SourceParser {
		t.Helper()
		p, err := CompileYAML09Source(id, map[string]YAML09EventDefinition{"event": def})
		if err != nil {
			t.Fatal(err)
		}
		return p
	}
	combined := compile("web", YAML09EventDefinition{
		Match:           `^(?P<ip>\S+) - - \[(?P<timestamp>[^\]]+)\] "(?P<method>\S+) (?P<path>[^? ]+)(?:\?(?P<query>[^ ]*))? (?P<protocol>[^"]+)" (?P<status>\d{3}) (?P<bytes>\d+) "(?:[^"\\]|\\.)*" "(?P<user_agent>(?:[^"\\]|\\.)*)"(?: "(?:[^"\\]|\\.)*")*$`,
		TimestampFormat: "02/Jan/2006:15:04:05 -0700", IP: "ip",
		Fields: map[string]request.FieldType{"method": request.FieldString, "path": request.FieldString, "query": request.FieldString, "protocol": request.FieldString, "status": request.FieldInt, "bytes": request.FieldInt, "user_agent": request.FieldString},
	})
	line := `198.51.100.8 - - [16/Dec/2026:09:10:11 +0700] "GET /search?q=two+words&tag=a%2Fb HTTP/1.1" 404 731 "-" "golden-agent/1.0" "0.125" "example.test"`
	event, err := combined.ParseRecord(line, YAML09ParseContext{})
	if err != nil || event.ParserID != "event" {
		t.Fatalf("combined extension parse: event=%+v err=%v", event, err)
	}

	custom := compile("captcha", YAML09EventDefinition{
		Match:           `^(?P<ip>\S+) \[(?P<timestamp>[^\]]+)\] "(?P<method>\S+) (?P<path>\S+) (?P<protocol>[^"]+)" (?P<status>\d{3}) (?P<bytes>\d+) "[^"]*" "(?P<user_agent>[^"]*)" (?P<response_origin>[^\s]*)$`,
		TimestampFormat: "02/Jan/2006:15:04:05 -0700", IP: "ip",
		Fields: map[string]request.FieldType{"method": request.FieldString, "path": request.FieldString, "protocol": request.FieldString, "status": request.FieldInt, "bytes": request.FieldInt, "user_agent": request.FieldString, "response_origin": request.FieldString},
	})
	line = `192.0.2.1 [16/Dec/2026:09:10:11 +0700] "GET / HTTP/1.1" 200 4 "-" "agent" `
	event, err = custom.ParseRecord(line, YAML09ParseContext{})
	if err != nil || event.Fields["response_origin"].Value != "" {
		t.Fatalf("empty response origin parse: event=%+v err=%v", event, err)
	}

	security := compile("ssh", YAML09EventDefinition{
		Match:           `^(?P<timestamp>[A-Z][a-z]{2}\s+[ 0-9][0-9] \d{2}:\d{2}:\d{2}) \S+ sshd(?:-session|-auth)?\[\d+\]: (?:Failed (?:password|publickey).* from |.*authentication failure.*rhost=)(?P<ip>[0-9a-fA-F:.]+)(?:\s|$).*$`,
		TimestampFormat: "Jan _2 15:04:05", IP: "ip",
	})
	for _, line = range []string{
		"Dec 16 09:10:12 host sshd[808]: Failed password for demo from 203.0.113.12 port 50221 ssh2",
		"Dec 16 09:10:13 host sshd-auth[809]: pam_unix(sshd:auth): authentication failure; rhost=203.0.113.13 user=root",
	} {
		event, err = security.ParseRecord(line, YAML09ParseContext{Year: 2026, Location: time.FixedZone("test", 7*60*60)})
		if err != nil || event.IP == nil {
			t.Fatalf("security fixture did not parse: event=%+v err=%v", event, err)
		}
	}
	if event, err = security.ParseRecord("Dec 16 09:10:13 host sshd-session[809]: Invalid user guest from 203.0.113.14 port 50222", YAML09ParseContext{Year: 2026, Location: time.FixedZone("test", 7*60*60)}); !IsIgnored(err) {
		t.Fatalf("failed-auth event unexpectedly matched invalid-user record: event=%+v err=%v", event, err)
	}

	netfilter := compile("netfilter", YAML09EventDefinition{
		Match:           `^(?P<timestamp>[A-Z][a-z]{2}\s+[ 0-9][0-9] \d{2}:\d{2}:\d{2}) \S+ kernel: .*?SRC=(?P<ip>[0-9a-fA-F:.]+).*?PROTO=(?P<protocol>[A-Za-z0-9]+).*?DPT=(?P<destination_port>\d{1,5})$`,
		TimestampFormat: "Jan _2 15:04:05", IP: "ip", Fields: map[string]request.FieldType{"protocol": request.FieldString, "destination_port": request.FieldInt},
	})
	event, err = netfilter.ParseRecord("Dec 16 09:10:14 host kernel: [UFW BLOCK] IN=eth0 OUT= MAC=aa:bb:cc SRC=2001:db8::14 DST=2001:db8::1 PROTO=TCP SPT=50223 DPT=443", YAML09ParseContext{Year: 2026, Location: time.FixedZone("test", 7*60*60)})
	if err != nil || event.Fields["destination_port"].Value != int64(443) {
		t.Fatalf("netfilter fixture parse: event=%+v err=%v", event, err)
	}
}
