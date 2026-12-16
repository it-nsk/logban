package parser

import (
	"fmt"
	"testing"

	"github.com/it-nsk/logban/internal/request"
)

const yaml09NginxBenchmarkLine = `203.0.113.7 - - [10/Oct/2000:13:55:36 -0700] "GET /?a=1 HTTP/1.1" 200 123 "-" "fixture-agent" "origin.test"`

// BenchmarkYAML09NginxParserParity compares the current legacy custom parser
// with the standalone YAML 0.9 parser on the same repeated access-log input.
func BenchmarkYAML09NginxParserParity(b *testing.B) {
	legacy, err := New(FormatNginxCustom, `'$remote_addr - - [$time_local] "$request" $status $body_bytes_sent "$http_referer" "$http_user_agent" "$logban_response_origin"';`)
	if err != nil {
		b.Fatal(err)
	}
	definitions := map[string]YAML09EventDefinition{
		"nginx_access_1": {
			Match:           `^(?P<ip>\S+) - - \[(?P<timestamp>[^\]]+)\] "(?P<method>\S+) (?P<path>[^? ]+)(?:\?[^ ]*)? (?P<protocol>[^"]+)" (?P<status>\d{3}) (?P<bytes>\d+) "(?:[^"\\]|\\.)*" "(?P<user_agent>(?:[^"\\]|\\.)*)" "(?P<response_origin>[^"]*)"$`,
			TimestampFormat: "02/Jan/2006:15:04:05 -0700",
			IP:              "ip",
			Fields: map[string]request.FieldType{
				"method": request.FieldString, "path": request.FieldString,
				"protocol": request.FieldString, "status": request.FieldInt,
				"bytes": request.FieldInt, "user_agent": request.FieldString,
				"response_origin": request.FieldString,
			},
		},
	}
	yaml09, err := CompileYAML09Source("nginx_access_log1", definitions)
	if err != nil {
		b.Fatal(err)
	}
	const inputSize = 256
	lines := make([]string, inputSize)
	for index := range lines {
		lines[index] = yaml09NginxBenchmarkLine
	}

	b.Run("legacy_custom", func(b *testing.B) {
		b.ReportAllocs()
		b.SetBytes(int64(len(yaml09NginxBenchmarkLine)))
		for index := 0; index < b.N; index++ {
			if _, err := legacy.Parse(lines[index%len(lines)]); err != nil {
				b.Fatal(err)
			}
		}
	})
	b.Run("yaml09", func(b *testing.B) {
		b.ReportAllocs()
		b.SetBytes(int64(len(yaml09NginxBenchmarkLine)))
		context := YAML09ParseContext{}
		for index := 0; index < b.N; index++ {
			if _, err := yaml09.ParseRecord(lines[index%len(lines)], context); err != nil {
				b.Fatal(fmt.Errorf("parse benchmark line %d: %w", index, err))
			}
		}
	})
}
