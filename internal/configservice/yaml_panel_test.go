package configservice

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/it-nsk/logban/internal/config"
)

func TestReadYAML09ReturnsPanelConfigShape(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.yaml")
	content := strings.Replace(yamlEditFixture, "fields: {path: string, flag: bool}", "fields: {path: string, flag: bool, bytes: int}", 1)
	if err := os.WriteFile(path, []byte(content), 0600); err != nil {
		t.Fatal(err)
	}
	s := &Service{Path: path}
	doc, err := s.ReadYAML09()
	if err != nil {
		t.Fatal(err)
	}
	if doc.Revision == "" || len(doc.Rules) != 2 || len(doc.Sources) != 1 {
		t.Fatalf("unexpected panel document: %+v", doc)
	}
	if doc.Rules[0].ID != "home" || doc.Rules[0].LogSource != "access" || doc.Rules[0].PathRegex != "" || doc.Rules[0].GroupBy != "ip" || doc.Rules[0].Threshold != 2 || doc.Rules[0].Window != "5s" {
		t.Fatalf("unexpected projected rule: %+v", doc.Rules[0])
	}
	if doc.IgnoreIPs == nil || doc.Sources[0].Type != "file" || doc.Sources[0].ID != "access" || !doc.Sources[0].Traffic {
		t.Fatalf("unexpected whitelist/source projection: %+v", doc)
	}
}

func TestSaveYAML09PanelChangesPreservesArbitraryConditions(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.yaml")
	content := strings.Replace(yamlEditFixture, "threshold: 2 # preserve field comment", "threshold: 2 # preserve field comment\n    # untouched condition metadata\n", 1)
	if err := os.WriteFile(path, []byte(content), 0600); err != nil {
		t.Fatal(err)
	}
	s := &Service{Path: path}
	before, err := s.ReadYAML09()
	if err != nil {
		t.Fatal(err)
	}
	ips := []string{"192.0.2.10", "198.51.100.0/24"}
	window := "15s"
	threshold := 8
	updated, err := s.SaveYAML09(Update{
		Revision:  before.Revision,
		IgnoreIPs: &ips,
		Rules:     map[string]RuleUpdate{"home": {Window: &window, Threshold: &threshold}},
	})
	if err != nil {
		t.Fatal(err)
	}
	if updated.Revision == before.Revision || updated.Rules[0].Window != window || updated.Rules[0].Threshold != threshold || len(updated.IgnoreIPs) != 2 {
		t.Fatalf("unexpected updated projection: %+v", updated)
	}
	after, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	for _, keep := range []string{"operator: exists", "operator: equals", "value: false", "# preserve root comment", "# preserve selected rule comment", "# preserve field comment", "second:"} {
		if !bytes.Contains(after, []byte(keep)) {
			t.Fatalf("save lost %q:\n%s", keep, after)
		}
	}
	if _, err := config.DecodeYAML09(bytes.NewReader(after)); err != nil {
		t.Fatalf("saved config is invalid: %v", err)
	}
	if _, err := s.SaveYAML09(Update{Revision: before.Revision, IgnoreIPs: &ips}); !errors.Is(err, ErrConflict) {
		t.Fatalf("stale revision error = %v", err)
	}
}

func TestSaveYAML09PanelAddsAndDeletesRulesThroughExistingForm(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.yaml")
	if err := os.WriteFile(path, []byte(yamlEditFixture), 0600); err != nil {
		t.Fatal(err)
	}
	s := &Service{Path: path}
	before, err := s.ReadYAML09()
	if err != nil {
		t.Fatal(err)
	}
	updated, err := s.SaveYAML09(Update{
		Revision:    before.Revision,
		DeleteRules: []string{"second"},
		AddRules: []Rule{{
			ID: "api", Enabled: true, Type: "rate", Action: config.RuleActionNFTables,
			LogSource: "access", PathRegex: `^/api/`, Window: "30s", Threshold: 5,
			GroupBy: "ip", RepeatBlockMultiplier: 1,
		}},
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(updated.Rules) != 2 || updated.Rules[0].ID != "api" {
		t.Fatalf("updated rule list = %+v", updated.Rules)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	cfg, err := config.DecodeYAML09(bytes.NewReader(data))
	if err != nil {
		t.Fatalf("saved YAML is invalid: %v", err)
	}
	if _, exists := cfg.Rules["second"]; exists {
		t.Fatal("deleted rule remains in YAML")
	}
	created, exists := cfg.Rules["api"]
	if !exists || created.Event != "access.request" || created.Window.String() != "30s" || created.Threshold != 5 || created.Action != "firewall" {
		t.Fatalf("created YAML rule = %+v", created)
	}
}

func TestSaveYAML09PanelEditsActionAndLeaseFields(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.yaml")
	if err := os.WriteFile(path, []byte(yamlEditFixture), 0600); err != nil {
		t.Fatal(err)
	}
	s := &Service{Path: path}
	before, err := s.ReadYAML09()
	if err != nil {
		t.Fatal(err)
	}
	action, duration, multiplier, maximum := config.RuleActionIPTables, "2h", 3, "24h"
	_, err = s.SaveYAML09(Update{Revision: before.Revision, Rules: map[string]RuleUpdate{
		"home": {Action: &action, BlockDuration: &duration, RepeatBlockMultiplier: &multiplier, RepeatBlockMaxDuration: &maximum},
	}})
	if err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	cfg, err := config.DecodeYAML09(bytes.NewReader(data))
	if err != nil {
		t.Fatalf("saved YAML is invalid: %v", err)
	}
	rule := cfg.Rules["home"]
	if cfg.Actions[rule.Action].Backend != "iptables" || rule.BlockDuration.String() != "2h0m0s" || rule.RepeatBlockMultiplier != 3 || rule.RepeatBlockMaxDuration.String() != "24h0m0s" {
		t.Fatalf("saved rule/action = %+v / %+v", rule, cfg.Actions[rule.Action])
	}
}

func TestSaveYAML09PanelUpdatesCaptchaCookieTTL(t *testing.T) {
	content := strings.Replace(yamlEditFixture, "actions:\n", "soft_block:\n  cookie_ttl: 30m\n  sites:\n    main:\n      hosts: [example.test]\n      log_sources: [access]\nactions:\n", 1)
	path := filepath.Join(t.TempDir(), "config.yaml")
	if err := os.WriteFile(path, []byte(content), 0600); err != nil {
		t.Fatal(err)
	}
	s := &Service{Path: path}
	before, err := s.ReadYAML09()
	if err != nil {
		t.Fatal(err)
	}
	ttl := "45m"
	if _, err := s.SaveYAML09(Update{Revision: before.Revision, CookieTTL: &ttl}); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	cfg, err := config.DecodeYAML09(bytes.NewReader(data))
	if err != nil {
		t.Fatalf("saved YAML is invalid: %v", err)
	}
	if cfg.SoftBlock.CookieTTL.String() != "45m0s" {
		t.Fatalf("cookie TTL = %s", cfg.SoftBlock.CookieTTL)
	}
}

func TestSaveYAML09PanelRejectsUnsupportedMutationWithoutWriting(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.yaml")
	if err := os.WriteFile(path, []byte(yamlEditFixture), 0600); err != nil {
		t.Fatal(err)
	}
	s := &Service{Path: path}
	doc, err := s.ReadYAML09()
	if err != nil {
		t.Fatal(err)
	}
	before, _ := os.ReadFile(path)
	group := "path"
	_, err = s.SaveYAML09(Update{Revision: doc.Revision, Rules: map[string]RuleUpdate{"home": {GroupBy: &group}}})
	if err == nil {
		t.Fatal("unsupported grouping change accepted")
	}
	after, _ := os.ReadFile(path)
	if !bytes.Equal(before, after) {
		t.Fatal("unsupported update modified YAML")
	}
}
