package config

import (
	"errors"
	"fmt"
	"net/netip"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/it-nsk/logban/internal/engine"
	"github.com/it-nsk/logban/internal/parser"
	"github.com/it-nsk/logban/internal/request"
)

const validYAML09Sample = `
system:
  database: /var/lib/logban/db.sqlite
  whitelist:
    - 192.0.2.10
    - 198.51.100.0/24
  rewrite_history: false
  release_missing: false

soft_block:
  cookie_ttl: 30m
  sites:
    main:
      hosts:
        - example.test
      log_sources:
        - nginx_access_log1

sources:
  nginx_access_log1:
    type: file
    path: /var/log/nginx/site_logban.log
    events:
      nginx_access_1:
        match: '^(?P<ip>\S+) - - \[(?P<timestamp>[^\]]+)\] "(?P<method>\S+) (?P<path>[^? ]+)(?:\?[^ ]*)? (?P<protocol>[^"]+)" (?P<status>\d{3}) (?P<bytes>\d+) "(?:[^"\\]|\\.)*" "(?P<user_agent>(?:[^"\\]|\\.)*)" "(?P<response_origin>[^"]*)"$'
        parse:
          timestamp:
            type: datetime
            format: '02/Jan/2006:15:04:05 -0700'
          ip: ip
          fields:
            method: string
            path: string
            status: int
            bytes: int
            user_agent: string
            response_origin: string

rules:
  site-soft:
    event: nginx_access_log1.nginx_access_1
    conditions:
      - field: path
        operator: regex
        value: '^/$'
    window: 10s
    threshold: 8
    group_by: [ip]
    action: challenge_1

actions:
  observe:
    type: void
    dedupe_for: 1m
  challenge_1:
    type: challenge
  firewall_nft:
    type: firewall
    backend: nftables
  firewall_iptables:
    type: firewall
    backend: iptables
`

func TestYAML09UniqueByRequiresTypedSourceFieldAndBuildsEngine(t *testing.T) {
	doc := strings.Replace(validYAML09Sample, "            status: int\n", "            status: int\n            destination_port: int\n", 1)
	doc = strings.Replace(doc, "    group_by: [ip]\n", "    group_by: [ip]\n    unique_by: destination_port\n", 1)
	cfg, err := DecodeYAML09(strings.NewReader(doc))
	if err != nil {
		t.Fatalf("decode unique_by config: %v", err)
	}
	if got := cfg.Rules["site-soft"].UniqueBy; got != "destination_port" {
		t.Fatalf("UniqueBy = %q", got)
	}
	if _, err := cfg.BuildUniversalEngine(); err != nil {
		t.Fatalf("build universal engine: %v", err)
	}
	bad := strings.Replace(doc, "unique_by: destination_port", "unique_by: missing_field", 1)
	if _, err := DecodeYAML09(strings.NewReader(bad)); err == nil {
		t.Fatal("unknown unique_by field accepted")
	}
}

func TestDecodeYAML09SampleShape(t *testing.T) {
	cfg, err := DecodeYAML09(strings.NewReader(validYAML09Sample))
	if err != nil {
		t.Fatal(err)
	}
	if cfg.System.Database != "/var/lib/logban/db.sqlite" || len(cfg.System.Whitelist) != 2 || cfg.System.RewriteHistory || cfg.System.ReleaseMissing {
		t.Fatalf("system = %+v", cfg.System)
	}
	if cfg.System.BlockDuration != 5*time.Minute || len(cfg.System.BlockTCPPorts) != 0 {
		t.Fatalf("default firewall policy = %s/%v", cfg.System.BlockDuration, cfg.System.BlockTCPPorts)
	}
	if cfg.SoftBlock == nil || cfg.SoftBlock.CookieTTL != 30*time.Minute || len(cfg.SoftBlock.Sites) != 1 {
		t.Fatalf("soft block = %+v", cfg.SoftBlock)
	}
	source, ok := cfg.Sources["nginx_access_log1"]
	if !ok || source.Type != "file" || source.Path != "/var/log/nginx/site_logban.log" || source.StartPosition != "end" || len(source.Events) != 1 {
		t.Fatalf("source = %+v present=%v", source, ok)
	}
	event := source.Events["nginx_access_1"]
	if event.Match == "" || event.Parse.Timestamp.Type != "datetime" || event.Parse.IP != "ip" || event.Parse.Fields["status"] != "int" {
		t.Fatalf("event definition = %+v", event)
	}
	rule := cfg.Rules["site-soft"]
	if rule.Event != "nginx_access_log1.nginx_access_1" || rule.Window != 10*time.Second || rule.Threshold != 8 || len(rule.GroupBy) != 1 || rule.GroupBy[0] != "ip" || rule.Action != "challenge_1" {
		t.Fatalf("rule = %+v", rule)
	}
	if len(rule.Conditions) != 1 || rule.Conditions[0].Field != "path" || rule.Conditions[0].Operator != "regex" || rule.Conditions[0].Value != "^/$" {
		t.Fatalf("conditions = %+v", rule.Conditions)
	}
	if cfg.Actions["observe"].Type != "void" || cfg.Actions["observe"].DedupeFor != time.Minute || cfg.Actions["firewall_nft"].Backend != "nftables" {
		t.Fatalf("actions = %+v", cfg.Actions)
	}
}

func TestYAML09FirewallPoliciesReachUniversalDetection(t *testing.T) {
	doc := strings.Replace(validYAML09Sample, "system:\n", "system:\n  block_duration: 20m\n  block_tcp_ports: [80, 443]\n", 1)
	doc = strings.Replace(doc, "    threshold: 8\n", "    threshold: 1\n", 1)
	doc = strings.Replace(doc, "    action: challenge_1\n", "    action: firewall_iptables\n    block_duration: 1s\n    repeat_block_multiplier: 3\n    repeat_block_max_duration: 24h\n", 1)
	cfg, err := DecodeYAML09(strings.NewReader(doc))
	if err != nil {
		t.Fatal(err)
	}
	if cfg.System.BlockDuration != 20*time.Minute || len(cfg.System.BlockTCPPorts) != 2 || cfg.System.BlockTCPPorts[0] != 80 || cfg.System.BlockTCPPorts[1] != 443 {
		t.Fatalf("system firewall policy = %+v", cfg.System)
	}
	rule := cfg.Rules["site-soft"]
	if rule.BlockDuration != time.Second || rule.BlockPermanent || rule.RepeatBlockMultiplier != 3 || rule.RepeatBlockMaxDuration != 24*time.Hour {
		t.Fatalf("parsed firewall rule policy = %+v", rule)
	}
	instance, err := cfg.BuildUniversalEngine()
	if err != nil {
		t.Fatal(err)
	}
	ip := netip.MustParseAddr("203.0.113.8")
	event := request.UniversalEvent{Timestamp: time.Date(2026, 12, 16, 10, 0, 0, 0, time.UTC), SourceID: "nginx_access_log1", ParserID: "nginx_access_1", IP: &ip, Fields: map[string]request.TypedField{
		"path": {Type: request.FieldString, Value: "/"},
	}}
	results, matched, err := instance.Process(event)
	if err != nil || !matched || len(results) != 1 || results[0].Detection == nil {
		t.Fatalf("universal detection result=%+v matched=%v err=%v", results, matched, err)
	}
	detection := results[0].Detection
	if detection.ActionType != "firewall" || detection.ActionBackend != "iptables" || detection.BlockDuration != time.Second || detection.BlockPermanent || detection.RepeatBlockMultiplier != 3 || detection.RepeatBlockMaxDuration != 24*time.Hour || len(detection.BlockTCPPorts) != 2 || detection.BlockTCPPorts[0] != 80 || detection.BlockTCPPorts[1] != 443 {
		t.Fatalf("action policy lost in detection: %+v", detection)
	}
}

func TestYAML09FirewallPolicyDefaultsAndPermanentNftables(t *testing.T) {
	for _, tc := range []struct {
		name, ruleFields string
		wantDuration     time.Duration
		wantPermanent    bool
	}{
		{name: "global default", wantDuration: 5 * time.Minute},
		{name: "permanent nftables", ruleFields: "    block_duration: permanent\n", wantPermanent: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			doc := strings.Replace(validYAML09Sample, "    action: challenge_1\n", "    action: firewall_nft\n"+tc.ruleFields, 1)
			doc = strings.Replace(doc, "    threshold: 8\n", "    threshold: 1\n", 1)
			cfg, err := DecodeYAML09(strings.NewReader(doc))
			if err != nil {
				t.Fatal(err)
			}
			instance, err := cfg.BuildUniversalEngine()
			if err != nil {
				t.Fatal(err)
			}
			ip := netip.MustParseAddr("203.0.113.8")
			event := request.UniversalEvent{Timestamp: time.Now(), SourceID: "nginx_access_log1", ParserID: "nginx_access_1", IP: &ip, Fields: map[string]request.TypedField{"path": {Type: request.FieldString, Value: "/"}}}
			results, _, err := instance.Process(event)
			if err != nil || len(results) != 1 || results[0].Detection == nil {
				t.Fatalf("universal detection result=%+v err=%v", results, err)
			}
			detection := results[0].Detection
			if detection.BlockDuration != tc.wantDuration || detection.BlockPermanent != tc.wantPermanent || detection.RepeatBlockMultiplier != 1 {
				t.Fatalf("resolved firewall policy = %+v", detection)
			}
		})
	}
}

func TestYAML09VoidDedupeForReachesUniversalDetection(t *testing.T) {
	doc := strings.Replace(validYAML09Sample, "    threshold: 8\n", "    threshold: 1\n", 1)
	doc = strings.Replace(doc, "    action: challenge_1\n", "    action: observe\n", 1)
	cfg, err := DecodeYAML09(strings.NewReader(doc))
	if err != nil {
		t.Fatal(err)
	}
	instance, err := cfg.BuildUniversalEngine()
	if err != nil {
		t.Fatal(err)
	}
	ip := netip.MustParseAddr("203.0.113.8")
	event := request.UniversalEvent{Timestamp: time.Date(2026, 12, 16, 10, 0, 0, 0, time.UTC), SourceID: "nginx_access_log1", ParserID: "nginx_access_1", IP: &ip, Fields: map[string]request.TypedField{
		"path": {Type: request.FieldString, Value: "/"},
	}}
	results, matched, err := instance.Process(event)
	if err != nil || !matched || len(results) != 1 || results[0].Detection == nil {
		t.Fatalf("universal detection result=%+v matched=%v err=%v", results, matched, err)
	}
	detection := results[0].Detection
	if detection.ActionType != "void" || detection.DedupeFor != time.Minute {
		t.Fatalf("void dedupe policy lost in detection: %+v", detection)
	}
}

func TestYAML09VoidDedupeForMinimumMatchesStoragePrecision(t *testing.T) {
	belowMinimum := strings.Replace(validYAML09Sample, "dedupe_for: 1m", "dedupe_for: 999µs", 1)
	if _, err := DecodeYAML09(strings.NewReader(belowMinimum)); err == nil {
		t.Fatal("void dedupe_for below 1ms was accepted")
	}
	minimum := strings.Replace(validYAML09Sample, "dedupe_for: 1m", "dedupe_for: 1ms", 1)
	cfg, err := DecodeYAML09(strings.NewReader(minimum))
	if err != nil {
		t.Fatalf("void dedupe_for at 1ms was rejected: %v", err)
	}
	if cfg.Actions["observe"].DedupeFor != time.Millisecond {
		t.Fatalf("dedupe_for = %s, want 1ms", cfg.Actions["observe"].DedupeFor)
	}
}

func TestYAML09BuildUniversalEngineCanEnableIdleWindowExpiry(t *testing.T) {
	cfg, err := DecodeYAML09(strings.NewReader(validYAML09Sample))
	if err != nil {
		t.Fatal(err)
	}
	cfg.Rules["site-soft"] = func() YAML09Rule {
		rule := cfg.Rules["site-soft"]
		rule.Threshold = 2
		return rule
	}()
	instance, err := cfg.BuildUniversalEngineWithOptions(engine.UniversalOptions{LiveClock: true})
	if err != nil {
		t.Fatal(err)
	}
	ip := netip.MustParseAddr("203.0.113.8")
	base := time.Date(2026, 12, 16, 10, 0, 0, 0, time.UTC)
	event := request.UniversalEvent{Timestamp: base, SourceID: "nginx_access_log1", ParserID: "nginx_access_1", IP: &ip, Fields: map[string]request.TypedField{"path": {Type: request.FieldString, Value: "/"}}}
	if _, _, err := instance.Process(event); err != nil {
		t.Fatal(err)
	}
	instance.AdvanceWallClock(base.Add(11 * time.Second))
	event.Timestamp = base.Add(time.Second)
	results, _, err := instance.Process(event)
	if err != nil {
		t.Fatal(err)
	}
	if len(results) != 1 || results[0].Count != 1 || results[0].Detection != nil {
		t.Fatalf("event after idle expiry=%+v, want a fresh one-event window", results)
	}
}

func TestDecodeYAML09ValidatesLegacyFirewallPolicyLimits(t *testing.T) {
	permanentIPTables := strings.Replace(validYAML09Sample, "action: challenge_1", "action: firewall_iptables", 1)
	permanentIPTables = strings.Replace(permanentIPTables, "    action: firewall_iptables\n", "    action: firewall_iptables\n    block_duration: permanent\n", 1)
	tooLongIPTables := strings.Replace(validYAML09Sample, "action: challenge_1", "action: firewall_iptables", 1)
	tooLongIPTables = strings.Replace(tooLongIPTables, "    action: firewall_iptables\n", "    action: firewall_iptables\n    block_duration: 2147484s\n", 1)
	missingRepeatMax := strings.Replace(validYAML09Sample, "action: challenge_1", "action: firewall_nft", 1)
	missingRepeatMax = strings.Replace(missingRepeatMax, "    action: firewall_nft\n", "    action: firewall_nft\n    repeat_block_multiplier: 2\n", 1)
	challengeDuration := strings.Replace(validYAML09Sample, "    action: challenge_1\n", "    action: challenge_1\n    block_duration: 10m\n", 1)
	invalidSystemDuration := strings.Replace(validYAML09Sample, "system:\n", "system:\n  block_duration: 90s\n", 1)
	duplicatePorts := strings.Replace(validYAML09Sample, "system:\n", "system:\n  block_tcp_ports: [80, 80]\n", 1)
	badPort := strings.Replace(validYAML09Sample, "system:\n", "system:\n  block_tcp_ports: [65536]\n", 1)
	tooLongRepeatIPTables := strings.Replace(validYAML09Sample, "action: challenge_1", "action: firewall_iptables", 1)
	tooLongRepeatIPTables = strings.Replace(tooLongRepeatIPTables, "    action: firewall_iptables\n", "    action: firewall_iptables\n    repeat_block_multiplier: 2\n    repeat_block_max_duration: 2147484s\n", 1)
	tooShortRuleDuration := strings.Replace(validYAML09Sample, "action: challenge_1", "action: firewall_nft", 1)
	tooShortRuleDuration = strings.Replace(tooShortRuleDuration, "    action: firewall_nft\n", "    action: firewall_nft\n    block_duration: 999ms\n", 1)
	tooShortRepeatMax := strings.Replace(validYAML09Sample, "action: challenge_1", "action: firewall_nft", 1)
	tooShortRepeatMax = strings.Replace(tooShortRepeatMax, "    action: firewall_nft\n", "    action: firewall_nft\n    repeat_block_multiplier: 2\n    repeat_block_max_duration: 999ms\n", 1)
	tooLargeMultiplier := strings.Replace(validYAML09Sample, "action: challenge_1", "action: firewall_nft", 1)
	tooLargeMultiplier = strings.Replace(tooLargeMultiplier, "    action: firewall_nft\n", "    action: firewall_nft\n    repeat_block_multiplier: 17\n    repeat_block_max_duration: 24h\n", 1)
	zeroMultiplier := strings.Replace(validYAML09Sample, "action: challenge_1", "action: firewall_nft", 1)
	zeroMultiplier = strings.Replace(zeroMultiplier, "    action: firewall_nft\n", "    action: firewall_nft\n    repeat_block_multiplier: 0\n", 1)
	for _, tc := range []struct{ name, doc string }{
		{"permanent iptables", permanentIPTables},
		{"iptables duration cap", tooLongIPTables},
		{"iptables repeat cap", tooLongRepeatIPTables},
		{"missing repeat max", missingRepeatMax},
		{"challenge rejects firewall duration", challengeDuration},
		{"global duration must use whole minutes", invalidSystemDuration},
		{"duplicate ports", duplicatePorts},
		{"out of range port", badPort},
		{"rule duration minimum", tooShortRuleDuration},
		{"repeat max minimum", tooShortRepeatMax},
		{"repeat multiplier maximum", tooLargeMultiplier},
		{"explicit zero repeat multiplier", zeroMultiplier},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := DecodeYAML09(strings.NewReader(tc.doc)); err == nil {
				t.Fatal("invalid firewall policy was accepted")
			}
		})
	}
	maxDuration := strings.Replace(validYAML09Sample, "action: challenge_1", "action: firewall_iptables", 1)
	maxDuration = strings.Replace(maxDuration, "    action: firewall_iptables\n", "    action: firewall_iptables\n    block_duration: 2147483s\n", 1)
	if _, err := DecodeYAML09(strings.NewReader(maxDuration)); err != nil {
		t.Fatalf("iptables exact maximum duration was rejected: %v", err)
	}
}

func TestDecodeYAML09CurrentConfigFileWhenPresent(t *testing.T) {
	data, err := os.ReadFile("../../config.yaml")
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			t.Skip("config.yaml is a local working-tree sample and is not included in every checkout")
		}
		t.Fatal(err)
	}
	if _, err := DecodeYAML09(strings.NewReader(string(data))); err != nil {
		t.Fatalf("current config.yaml is invalid: %v", err)
	}
}

func TestYAML09ConfigCompilesSourceAndParsesFixture(t *testing.T) {
	data, err := os.ReadFile("../../config.yaml")
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			t.Skip("config.yaml is a local working-tree sample and is not included in every checkout")
		}
		t.Fatal(err)
	}
	decoded, err := DecodeYAML09(strings.NewReader(string(data)))
	if err != nil {
		t.Fatal(err)
	}
	source, ok := decoded.Sources["nginx_access_log1"]
	if !ok {
		t.Fatal("config.yaml is missing nginx_access_log1")
	}
	compiled, err := source.CompileParser("nginx_access_log1")
	if err != nil {
		t.Fatal(err)
	}
	line := `203.0.113.7 - - [10/Oct/2000:13:55:36 -0700] "GET /?a=1 HTTP/1.1" 200 123 "-" "fixture-agent" "origin.test"`
	event, err := compiled.ParseRecord(line, parser.YAML09ParseContext{})
	if err != nil {
		t.Fatal(err)
	}
	legacyParser, err := parser.New(parser.FormatNginxCustom, `'$remote_addr - - [$time_local] "$request" $status $body_bytes_sent "$http_referer" "$http_user_agent" "$logban_response_origin"';`)
	if err != nil {
		t.Fatal(err)
	}
	legacy, err := legacyParser.Parse(line)
	if err != nil {
		t.Fatal(err)
	}
	if event.SourceID != "nginx_access_log1" || event.ParserID != "nginx_access_1" || event.Raw != line || event.Timestamp.Year() != 2000 {
		t.Fatalf("event metadata = %+v", event)
	}
	if event.IP == nil || event.IP.String() != "203.0.113.7" {
		t.Fatalf("event IP = %v", event.IP)
	}
	for name, want := range map[string]any{"method": "GET", "path": "/", "status": int64(200), "bytes": int64(123), "response_origin": "origin.test"} {
		field, exists := event.Fields[name]
		if !exists || field.Value != want {
			t.Errorf("field %q = %#v, present=%v; want %#v", name, field.Value, exists, want)
		}
	}
	if !event.Timestamp.Equal(legacy.Timestamp) || event.IP == nil || *event.IP != legacy.IP {
		t.Errorf("timestamp/IP differ from legacy: YAML09=(%v,%v), legacy=(%v,%v)", event.Timestamp, event.IP, legacy.Timestamp, legacy.IP)
	}
	parityFields := map[string]any{
		"method": legacy.Method, "path": legacy.Path, "status": int64(legacy.Status),
		"user_agent": legacy.UserAgent, "response_origin": legacy.ResponseOrigin,
	}
	if legacy.ResponseBytes == nil {
		t.Fatal("legacy parser did not produce response bytes")
	}
	parityFields["bytes"] = *legacy.ResponseBytes
	for name, want := range parityFields {
		if got := event.Fields[name].Value; got != want {
			t.Errorf("YAML09 field %q = %#v; legacy = %#v", name, got, want)
		}
	}
}

func TestYAML09ConfigParserAndEngineIntegration(t *testing.T) {
	data, err := os.ReadFile("../../config.yaml")
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			t.Skip("config.yaml is a local working-tree sample and is not included in every checkout")
		}
		t.Fatal(err)
	}
	config, err := DecodeYAML09(strings.NewReader(string(data)))
	if err != nil {
		t.Fatal(err)
	}
	rule := config.Rules["site-soft"]
	if rule.Threshold != 8 || rule.Action != "challenge_1" {
		t.Fatalf("sample rule threshold/action = %d/%q, want 8/challenge_1", rule.Threshold, rule.Action)
	}
	compiledParser, err := config.Sources["nginx_access_log1"].CompileParser("nginx_access_log1")
	if err != nil {
		t.Fatal(err)
	}
	universalEngine, err := config.BuildUniversalEngine()
	if err != nil {
		t.Fatal(err)
	}
	legacyParser, err := parser.New(parser.FormatNginxCustom, `'$remote_addr - - [$time_local] "$request" $status $body_bytes_sent "$http_referer" "$http_user_agent" "$logban_response_origin"';`)
	if err != nil {
		t.Fatal(err)
	}
	legacyEngine, err := engine.NewWithOptions([]engine.Rule{{
		ID: "site-soft", LogSource: "nginx_access_log1", PathRegex: `^/$`,
		Window: rule.Window, Threshold: rule.Threshold, GroupBy: engine.GroupByIP,
	}}, engine.Options{IgnoreIPs: append([]string(nil), config.System.Whitelist...)})
	if err != nil {
		t.Fatal(err)
	}
	base := time.Date(2000, time.October, 10, 13, 55, 36, 0, time.FixedZone("-0700", -7*60*60))
	type outcome struct {
		matched   bool
		count     int
		detected  bool
		universal *engine.UniversalDetection
	}
	processLine := func(at time.Time, path string) (outcome, outcome) {
		t.Helper()
		line := fmt.Sprintf(`203.0.113.7 - - [%s] "GET %s HTTP/1.1" 200 123 "-" "fixture-agent" "application"`, at.Format("02/Jan/2006:15:04:05 -0700"), path)
		event, parseErr := compiledParser.ParseRecord(line, parser.YAML09ParseContext{})
		if parseErr != nil {
			t.Fatal(parseErr)
		}
		results, matched, processErr := universalEngine.Process(event)
		if processErr != nil {
			t.Fatal(processErr)
		}
		universalResult := outcome{matched: matched}
		if len(results) > 0 {
			universalResult.count = results[0].Count
			universalResult.detected = results[0].Detection != nil
			universalResult.universal = results[0].Detection
		}
		legacyEvent, parseErr := legacyParser.Parse(line)
		if parseErr != nil {
			t.Fatal(parseErr)
		}
		legacyResults, legacyMatched, processErr := legacyEngine.ProcessWithMatch(legacyEvent)
		if processErr != nil {
			t.Fatal(processErr)
		}
		legacyResult := outcome{matched: legacyMatched}
		if len(legacyResults) > 0 {
			legacyResult.count = legacyResults[0].Count
			legacyResult.detected = legacyResults[0].Detection != nil
		}
		if universalResult.matched != legacyResult.matched || universalResult.count != legacyResult.count || universalResult.detected != legacyResult.detected {
			t.Errorf("legacy/universal parity for %q: legacy=%+v universal=%+v", path, legacyResult, universalResult)
		}
		return universalResult, legacyResult
	}
	if universalResult, legacyResult := processLine(base, "/other"); universalResult.matched || universalResult.universal != nil || legacyResult.matched || legacyResult.detected {
		t.Fatalf("non-matching path universal=%+v legacy=%+v", universalResult, legacyResult)
	}
	for index := 1; index <= 8; index++ {
		universalResult, legacyResult := processLine(base.Add(time.Duration(index)*time.Second), "/")
		if !universalResult.matched {
			t.Fatalf("matching record %d was not reported as matched", index)
		}
		if index < 8 && universalResult.universal != nil {
			t.Fatalf("record %d detected before threshold: %+v", index, universalResult.universal)
		}
		if index == 8 {
			if universalResult.universal == nil || universalResult.universal.Action != "challenge_1" || universalResult.universal.SourceID != "nginx_access_log1" || universalResult.universal.ParserID != "nginx_access_1" || universalResult.universal.Count != 8 {
				t.Fatalf("threshold detection = %+v", universalResult.universal)
			}
			if legacyResult.count != 8 || !legacyResult.detected {
				t.Fatalf("legacy threshold result = %+v", legacyResult)
			}
		}
	}
}

func TestDecodeYAML09AcceptsDayDurationSuffix(t *testing.T) {
	doc := strings.Replace(validYAML09Sample, "window: 10s", "window: 1d", 1)
	doc = strings.Replace(doc, "dedupe_for: 1m", "dedupe_for: 1d", 1)
	doc = strings.Replace(doc, "cookie_ttl: 30m", "cookie_ttl: 1d", 1)
	cfg, err := DecodeYAML09(strings.NewReader(doc))
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Rules["site-soft"].Window != 24*time.Hour {
		t.Errorf("window = %s, want 24h", cfg.Rules["site-soft"].Window)
	}
	if cfg.Actions["observe"].DedupeFor != 24*time.Hour {
		t.Errorf("dedupe_for = %s, want 24h", cfg.Actions["observe"].DedupeFor)
	}
	if cfg.SoftBlock.CookieTTL != 24*time.Hour {
		t.Errorf("cookie_ttl = %s, want 24h", cfg.SoftBlock.CookieTTL)
	}
}

func TestDecodeYAML09RejectsPathsAndValidatesPerSourceStartPosition(t *testing.T) {
	for _, value := range []string{"[]", "[/var/log/nginx/site_logban-rotated.log]", "null"} {
		doc := strings.Replace(validYAML09Sample, "    path: /var/log/nginx/site_logban.log\n", "    paths: "+value+"\n", 1)
		if _, err := DecodeYAML09(strings.NewReader(doc)); err == nil {
			t.Fatalf("paths: %s was accepted", value)
		}
	}
	cfg, err := DecodeYAML09(strings.NewReader(validYAML09Sample))
	if err != nil {
		t.Fatal(err)
	}
	if got := cfg.Sources["nginx_access_log1"].StartPosition; got != "end" {
		t.Fatalf("default start_position = %q, want end", got)
	}
	for _, position := range []string{"beginning", "end"} {
		doc := strings.Replace(validYAML09Sample, "    type: file\n", "    type: file\n    start_position: "+position+"\n", 1)
		cfg, err := DecodeYAML09(strings.NewReader(doc))
		if err != nil {
			t.Fatalf("start_position %q: %v", position, err)
		}
		if got := cfg.Sources["nginx_access_log1"].StartPosition; got != position {
			t.Fatalf("start_position = %q, want %q", got, position)
		}
	}
	invalid := strings.Replace(validYAML09Sample, "    type: file\n", "    type: file\n    start_position: middle\n", 1)
	if _, err := DecodeYAML09(strings.NewReader(invalid)); err == nil {
		t.Fatal("invalid start_position was accepted")
	}
}

func TestDecodeYAML09RequiresGloballyUniqueEventIDs(t *testing.T) {
	doc := strings.Replace(validYAML09Sample,
		"rules:\n", "  second_source:\n    type: file\n    path: /var/log/nginx/second.log\n    events:\n      nginx_access_1:\n        match: '^(?P<timestamp>.*)$'\n        parse:\n          timestamp:\n            type: datetime\n            format: RFC3339Nano\n          fields: {}\nrules:\n", 1)
	if _, err := DecodeYAML09(strings.NewReader(doc)); err == nil || !strings.Contains(err.Error(), "globally unique") {
		t.Fatalf("duplicate event ID error = %v", err)
	}
}

func TestDecodeYAML09RejectsUnknownFieldsAndMultipleDocuments(t *testing.T) {
	for _, tc := range []struct {
		name string
		doc  string
	}{
		{name: "unknown top-level field", doc: strings.Replace(validYAML09Sample, "system:\n", "unexpected: true\nsystem:\n", 1)},
		{name: "unknown nested field", doc: strings.Replace(validYAML09Sample, "    type: file\n", "    type: file\n    parser: legacy\n", 1)},
		{name: "unknown condition field", doc: strings.Replace(validYAML09Sample, "        operator: regex\n", "        operator: regex\n        regex_flags: i\n", 1)},
		{name: "second document", doc: validYAML09Sample + "\n---\nother: true\n"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := DecodeYAML09(strings.NewReader(tc.doc)); err == nil {
				t.Fatal("invalid YAML document was accepted")
			}
		})
	}
}

func TestDecodeYAML09ValidatesRequiredTypesAndReferences(t *testing.T) {
	existsWithNull := strings.Replace(
		validYAML09Sample,
		`      - field: path
        operator: regex
        value: '^/$'`,
		`      - field: path
        operator: exists
        value: null`,
		1,
	)
	if _, err := DecodeYAML09(strings.NewReader(existsWithNull)); err == nil {
		t.Fatal("exists condition with explicit null value was accepted")
	}

	cases := []struct {
		name string
		doc  string
	}{
		{name: "missing system boolean", doc: strings.Replace(validYAML09Sample, "  release_missing: false\n", "", 1)},
		{name: "invalid database path", doc: strings.Replace(validYAML09Sample, "/var/lib/logban/db.sqlite", "relative.sqlite", 1)},
		{name: "wrong condition value type", doc: strings.Replace(validYAML09Sample, "value: '^/$'", "value: 42", 1)},
		{name: "unknown condition field", doc: strings.Replace(validYAML09Sample, "field: path", "field: missing", 1)},
		{name: "invalid event reference", doc: strings.Replace(validYAML09Sample, "nginx_access_log1.nginx_access_1", "nginx_access_log1.no_such_event", 1)},
		{name: "unknown action reference", doc: strings.Replace(validYAML09Sample, "action: challenge_1", "action: missing_action", 1)},
		{name: "group_by must be an ip list", doc: strings.Replace(validYAML09Sample, "group_by: [ip]", "group_by: ip", 1)},
		{name: "invalid duration", doc: strings.Replace(validYAML09Sample, "window: 10s", "window: someday", 1)},
		{name: "invalid whitelist IP", doc: strings.Replace(validYAML09Sample, "192.0.2.10", "example.test", 1)},
		{name: "invalid event regex", doc: strings.Replace(validYAML09Sample, `match: '^(?P<ip>\S+) - - \[(?P<timestamp>[^\]]+)\] "(?P<method>\S+) (?P<path>[^? ]+)(?:\?[^ ]*)? (?P<protocol>[^"]+)" (?P<status>\d{3}) (?P<bytes>\d+) "(?:[^"\\]|\\.)*" "(?P<user_agent>(?:[^"\\]|\\.)*)" "(?P<response_origin>[^"]*)"$'`, `match: '['`, 1)},
		{name: "invalid condition regex", doc: strings.Replace(validYAML09Sample, "value: '^/$'", "value: '['", 1)},
		{name: "missing void dedupe", doc: strings.Replace(validYAML09Sample, "    dedupe_for: 1m\n", "", 1)},
		{name: "invalid firewall backend", doc: strings.Replace(validYAML09Sample, "backend: nftables", "backend: shell", 1)},
		{name: "challenge source unbound", doc: strings.Replace(validYAML09Sample, "        - nginx_access_log1\n", "        - another_source\n", 1)},
		{name: "invalid site host", doc: strings.Replace(validYAML09Sample, "- example.test", "- Example.TEST", 1)},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := DecodeYAML09(strings.NewReader(tc.doc)); err == nil {
				t.Fatal("invalid YAML configuration was accepted")
			}
		})
	}
}

func TestDecodeYAML09ValidatesTypedEqualsInAndExistsConditions(t *testing.T) {
	validConditions := strings.Replace(validYAML09Sample, `      - field: path
        operator: regex
        value: '^/$'`, `      - field: status
        operator: equals
        value: 403
      - field: status
        operator: in
        value: [403, 404]
      - field: bytes
        operator: exists`, 1)
	cfg, err := DecodeYAML09(strings.NewReader(validConditions))
	if err != nil {
		t.Fatal(err)
	}
	conditions := cfg.Rules["site-soft"].Conditions
	if len(conditions) != 3 || conditions[0].Value != int64(403) {
		t.Fatalf("typed conditions = %+v", conditions)
	}
	inValues, ok := conditions[1].Value.([]any)
	if !ok || len(inValues) != 2 || inValues[0] != int64(403) || inValues[1] != int64(404) {
		t.Fatalf("in values = %#v", conditions[1].Value)
	}
	if conditions[2].Value != nil || conditions[2].Operator != "exists" {
		t.Fatalf("exists condition = %+v", conditions[2])
	}
}

func TestDecodeYAML09JournaldSource(t *testing.T) {
	doc := `system:
  database: /tmp/logban-journal.sqlite
  whitelist: []
  rewrite_history: false
  release_missing: false
sources:
  auth:
    type: journald
    journal:
      uid: "0"
      units: [sshd.service]
      commands: [sshd, sshd-session]
    events:
      ssh_failed:
        match: '^Failed for (?P<ip>[^ ]+): (?P<reason>.+)$'
        parse:
          ip: ip
          fields:
            reason: string
rules:
  observe_failed:
    event: auth.ssh_failed
    conditions:
      - field: reason
        operator: exists
    window: 10s
    threshold: 1
    group_by: [ip]
    action: observe
actions:
  observe:
    type: void
    dedupe_for: 1m
`
	cfg, err := DecodeYAML09(strings.NewReader(doc))
	if err != nil {
		t.Fatal(err)
	}
	source := cfg.Sources["auth"]
	if source.Type != "journald" || source.Path != "" || source.Journal == nil || source.Journal.UID != "0" || len(source.Journal.Units) != 1 {
		t.Fatalf("journald source = %+v", source)
	}
	compiled, err := source.CompileJournalParser("auth")
	if err != nil {
		t.Fatal(err)
	}
	if got := compiled.ParseJournalRecords(parser.JournalRecord{Timestamp: "1700000000000000", Cursor: "c", UID: "0", Unit: "sshd.service", Command: "sshd", Message: "Failed for 192.0.2.1: denied"}, parser.YAML09ParseContext{}); len(got.Events) != 1 {
		t.Fatalf("parsed events = %+v", got)
	}
	for _, replacement := range []struct{ old, new string }{
		{"units: [sshd.service]", "units: []"},
		{"        parse:\n          ip: ip", "        parse:\n          timestamp:\n            type: datetime\n          ip: ip"},
	} {
		if _, err := DecodeYAML09(strings.NewReader(strings.Replace(doc, replacement.old, replacement.new, 1))); err == nil {
			t.Fatalf("invalid journal config accepted after %q", replacement.old)
		}
	}
}

func TestDecodeYAML09PipeSourceUsesArgv(t *testing.T) {
	doc := strings.Replace(validYAML09Sample,
		"    type: file\n    path: /var/log/nginx/site_logban.log",
		"    type: pipe\n    command: [/usr/bin/log-reader, --format, 'plain text']", 1)
	cfg, err := DecodeYAML09(strings.NewReader(doc))
	if err != nil {
		t.Fatal(err)
	}
	source := cfg.Sources["nginx_access_log1"]
	if source.Type != "pipe" || source.Path != "" || len(source.Command) != 3 || source.Command[0] != "/usr/bin/log-reader" || source.Command[2] != "plain text" {
		t.Fatalf("pipe source = %+v", source)
	}
	if _, err := source.CompileParser("nginx_access_log1"); err != nil {
		t.Fatalf("compile pipe event parser: %v", err)
	}
	invalid := []string{
		strings.Replace(doc, "command: [/usr/bin/log-reader, --format, 'plain text']", "command: []", 1),
		strings.Replace(doc, "command: [/usr/bin/log-reader, --format, 'plain text']", "command: /usr/bin/log-reader", 1),
		strings.Replace(doc, "command: [/usr/bin/log-reader, --format, 'plain text']", "command: [/usr/bin/log-reader]\n    path: /tmp/log", 1),
		strings.Replace(doc, "command: [/usr/bin/log-reader, --format, 'plain text']", "command: [/usr/bin/log-reader]\n    start_position: beginning", 1),
		strings.Replace(doc, "command: [/usr/bin/log-reader, --format, 'plain text']", "command: ['', arg]", 1),
	}
	for i, candidate := range invalid {
		if _, err := DecodeYAML09(strings.NewReader(candidate)); err == nil {
			t.Fatalf("invalid pipe config %d was accepted", i)
		}
	}
}
