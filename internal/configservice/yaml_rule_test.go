package configservice

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/it-nsk/logban/internal/config"
	"gopkg.in/yaml.v3"
)

const yamlEditFixture = `# preserve root comment
system:
  database: /tmp/state.sqlite
  whitelist: []
  rewrite_history: false
  release_missing: false
sources:
  access:
    type: file
    path: /tmp/access.log
    events:
      request:
        match: '^(?P<timestamp>.+) (?P<ip>\\S+) (?P<path>\\S+) (?P<flag>\\S+)$'
        parse:
          timestamp: {type: datetime, format: RFC3339Nano}
          ip: ip
          fields: {path: string, flag: bool}
actions:
  firewall: {type: firewall, backend: nftables}
rules:
  home: # preserve selected rule comment
    event: access.request
    conditions:
      - field: path
        operator: exists
      - field: flag
        operator: equals
        value: false
    window: 5s
    threshold: 2 # preserve field comment
    group_by: [ip]
    action: firewall
  second:
    event: access.request
    conditions:
      - {field: path, operator: exists}
    window: 10s
    threshold: 3
    group_by: [ip]
    action: firewall
`

func TestSaveYAML09RulePatchesOnlySelectedASTAndPreservesFalseComments(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.yaml")
	if err := os.WriteFile(path, []byte(yamlEditFixture), 0640); err != nil {
		t.Fatal(err)
	}
	s := &Service{Path: path}
	preview, err := s.PreviewYAML09()
	if err != nil {
		t.Fatal(err)
	}
	before, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	threshold := 4
	conditions := []config.YAML09Condition{{Field: "flag", Operator: "equals", Value: false}}
	updated, err := s.SaveYAML09Rule("home", YAML09RuleUpdate{
		Revision: preview.Revision,
		Patch:    YAML09RulePatch{Threshold: &threshold, Conditions: &conditions},
	})
	if err != nil {
		t.Fatal(err)
	}
	if updated.Revision == preview.Revision {
		t.Fatal("revision did not change")
	}
	after, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	for _, preserved := range []string{"# preserve root comment", "# preserve selected rule comment", "threshold: 4 # preserve field comment", "value: false", "  second:"} {
		if !bytes.Contains(after, []byte(preserved)) {
			t.Fatalf("patched YAML lost %q:\n%s", preserved, after)
		}
	}
	var config struct {
		Rules map[string]struct {
			Threshold int `yaml:"threshold"`
		} `yaml:"rules"`
	}
	if err := yaml.Unmarshal(after, &config); err != nil {
		t.Fatal(err)
	}
	if config.Rules["home"].Threshold != 4 || config.Rules["second"].Threshold != 3 {
		t.Fatalf("wrong rules after patch: %+v", config.Rules)
	}
	if !strings.Contains(string(before), "# preserve root comment") {
		t.Fatal("test fixture comment missing")
	}
	if _, err := s.SaveYAML09Rule("home", YAML09RuleUpdate{Revision: preview.Revision, Patch: YAML09RulePatch{Threshold: &threshold}}); !errors.Is(err, ErrConflict) {
		t.Fatalf("stale revision error = %v", err)
	}
}

func TestSaveYAML09RuleInvalidPatchDoesNotChangeFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.yaml")
	if err := os.WriteFile(path, []byte(yamlEditFixture), 0600); err != nil {
		t.Fatal(err)
	}
	s := &Service{Path: path}
	preview, err := s.PreviewYAML09()
	if err != nil {
		t.Fatal(err)
	}
	before, _ := os.ReadFile(path)
	invalid := 0
	if _, err := s.SaveYAML09Rule("home", YAML09RuleUpdate{Revision: preview.Revision, Patch: YAML09RulePatch{Threshold: &invalid}}); err == nil {
		t.Fatal("invalid threshold accepted")
	}
	after, _ := os.ReadFile(path)
	if !bytes.Equal(before, after) {
		t.Fatal("invalid update changed source config")
	}
	if _, err := s.SaveYAML09Rule("missing", YAML09RuleUpdate{Revision: preview.Revision, Patch: YAML09RulePatch{Threshold: ptr(3)}}); err == nil {
		t.Fatal("unknown rule accepted")
	}
}

func ptr[T any](value T) *T { return &value }
