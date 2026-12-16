package configservice

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestYAML09PreviewIsStrictAndRedactsCommandAndValues(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.yaml")
	content := `system:
  database: /tmp/state.sqlite
  whitelist: []
  rewrite_history: false
  release_missing: false
sources:
  stream:
    type: pipe
    command: ["/usr/bin/tail", "--token=do-not-return"]
    events:
      access:
        match: '^(?P<timestamp>.+) (?P<ip>\\S+) (?P<path>\\S+)$'
        parse:
          timestamp: {type: datetime, format: RFC3339Nano}
          ip: ip
          fields: {path: string}
rules:
  home:
    event: stream.access
    conditions:
      - {field: path, operator: equals, value: /secret-value}
    window: 5s
    threshold: 2
    group_by: [ip]
    action: observe
actions:
  observe: {type: void, dedupe_for: 1m}
`
	if err := os.WriteFile(path, []byte(content), 0600); err != nil {
		t.Fatal(err)
	}
	s := &Service{Path: path}
	preview, err := s.PreviewYAML09()
	if err != nil {
		t.Fatal(err)
	}
	if preview.Format != "yaml09" || len(preview.Sources) != 1 || preview.Sources[0].ID != "stream" || len(preview.Rules) != 1 || preview.Rules[0].Event != "stream.access" {
		t.Fatalf("unexpected preview: %+v", preview)
	}
	encoded, err := json.Marshal(preview)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(encoded), "do-not-return") || strings.Contains(string(encoded), "secret-value") {
		t.Fatalf("preview leaked command/value: %s", encoded)
	}
	if ok, err := s.IsYAML09(); err != nil || !ok {
		t.Fatalf("IsYAML09 = %v, %v", ok, err)
	}
	invalid := strings.Replace(content, "observe: {type: void, dedupe_for: 1m}", "observe: {type: void, dedupe_for: 1m, unknown: true}", 1)
	if err := os.WriteFile(path, []byte(invalid), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := s.PreviewYAML09(); err == nil {
		t.Fatal("strict preview accepted unknown YAML field")
	}
}
