package engine

import (
	"math"
	"net/netip"
	"testing"
	"time"

	"github.com/it-nsk/logban/internal/request"
)

func TestUniversalEngineRequiresDedupeForVoidAction(t *testing.T) {
	rule := UniversalRule{
		ID: "observe", Event: "src.event", Window: time.Second, Threshold: 1,
		GroupBy: []string{"ip"}, Action: "observe", ActionType: "void",
		Conditions: []UniversalCondition{{Field: "kind", Operator: "exists"}},
	}
	if _, err := NewUniversalEngine([]UniversalRule{rule}, UniversalOptions{}); err == nil {
		t.Fatal("void action without dedupe_for was accepted")
	}
	rule.DedupeFor = time.Minute
	if _, err := NewUniversalEngine([]UniversalRule{rule}, UniversalOptions{}); err != nil {
		t.Fatalf("valid void dedupe_for was rejected: %v", err)
	}
}

func TestUniversalEngineUniqueByCountsDistinctTypedValues(t *testing.T) {
	instance, err := NewUniversalEngine([]UniversalRule{{
		ID: "scan", Event: "netfilter.packet", Window: time.Minute, Threshold: 2,
		GroupBy: []string{"ip"}, UniqueBy: "destination_port", Action: "observe", ActionType: "void", DedupeFor: time.Minute,
		Conditions: []UniversalCondition{{Field: "destination_port", Operator: "exists"}},
	}}, UniversalOptions{})
	if err != nil {
		t.Fatal(err)
	}
	base := time.Date(2026, 12, 16, 10, 0, 0, 0, time.UTC)
	for i, port := range []int64{22, 22, 443} {
		event := universalTestEvent(base.Add(time.Duration(i)*time.Second), "netfilter", "packet", "192.0.2.1", map[string]request.TypedField{
			"destination_port": {Type: request.FieldInt, Value: port},
		})
		got, _, err := instance.Process(event)
		if err != nil {
			t.Fatal(err)
		}
		want := 1
		if i == 2 {
			want = 2
		}
		if len(got) != 1 || got[0].Count != want {
			t.Fatalf("event %d count = %#v, want %d", i, got, want)
		}
	}
}

func TestUniversalEngineConditionsUseTypedANDAndEventIdentity(t *testing.T) {
	instance, err := NewUniversalEngine([]UniversalRule{{
		ID: "home", Event: "web.access", Window: time.Minute, Threshold: 2,
		GroupBy: []string{"ip"}, Action: "challenge",
		Conditions: []UniversalCondition{
			{Field: "method", Operator: "equals", Value: "GET"},
			{Field: "path", Operator: "regex", Value: `^/$`},
			{Field: "status", Operator: "in", Value: []any{int64(200), int64(201)}},
			{Field: "user_agent", Operator: "exists"},
		},
	}}, UniversalOptions{})
	if err != nil {
		t.Fatal(err)
	}
	base := time.Date(2026, 12, 16, 10, 0, 0, 0, time.UTC)
	first := universalTestEvent(base, "web", "access", "192.0.2.10", map[string]request.TypedField{
		"method":     {Type: request.FieldString, Value: "GET"},
		"path":       {Type: request.FieldString, Value: "/"},
		"status":     {Type: request.FieldInt, Value: int64(200)},
		"user_agent": {Type: request.FieldString, Value: ""},
	})
	results, matched, err := instance.Process(first)
	if err != nil || !matched || len(results) != 1 || results[0].Count != 1 || results[0].Detection != nil {
		t.Fatalf("first event result=%+v matched=%v err=%v", results, matched, err)
	}
	second := universalTestEvent(base.Add(time.Second), "web", "access", "192.0.2.10", map[string]request.TypedField{
		"method":     {Type: request.FieldString, Value: "GET"},
		"path":       {Type: request.FieldString, Value: "/"},
		"status":     {Type: request.FieldInt, Value: int64(201)},
		"user_agent": {Type: request.FieldString, Value: "agent"},
	})
	results, matched, err = instance.Process(second)
	if err != nil || !matched || len(results) != 1 || results[0].Count != 2 || results[0].Detection == nil {
		t.Fatalf("second event result=%+v matched=%v err=%v", results, matched, err)
	}
	detection := results[0].Detection
	if detection.SourceID != "web" || detection.ParserID != "access" || detection.Action != "challenge" || detection.Threshold != 2 || detection.RuleRevision == "" {
		t.Fatalf("detection identity/action = %+v", detection)
	}
	wrongSource := second
	wrongSource.Timestamp = base.Add(2 * time.Second)
	wrongSource.SourceID = "other"
	if results, matched, err := instance.Process(wrongSource); err != nil || matched || len(results) != 0 {
		t.Fatalf("wrong source result=%+v matched=%v err=%v", results, matched, err)
	}
	missingExists := universalTestEvent(base.Add(3*time.Second), "web", "access", "192.0.2.10", map[string]request.TypedField{
		"method": {Type: request.FieldString, Value: "GET"},
		"path":   {Type: request.FieldString, Value: "/"},
		"status": {Type: request.FieldInt, Value: int64(200)},
	})
	if results, matched, err := instance.Process(missingExists); err != nil || matched || len(results) != 0 {
		t.Fatalf("missing exists result=%+v matched=%v err=%v", results, matched, err)
	}
}

func TestUniversalEnginePreservesMissingEmptyZeroAndFalse(t *testing.T) {
	instance, err := NewUniversalEngine([]UniversalRule{{
		ID: "typed", Event: "src.event", Window: time.Minute, Threshold: 1, GroupBy: []string{"ip"}, Action: "observe",
		Conditions: []UniversalCondition{
			{Field: "empty", Operator: "equals", Value: ""},
			{Field: "zero", Operator: "equals", Value: int64(0)},
			{Field: "false", Operator: "equals", Value: false},
		},
	}}, UniversalOptions{})
	if err != nil {
		t.Fatal(err)
	}
	event := universalTestEvent(time.Now(), "src", "event", "198.51.100.4", map[string]request.TypedField{
		"empty": {Type: request.FieldString, Value: ""},
		"zero":  {Type: request.FieldInt, Value: int64(0)},
		"false": {Type: request.FieldBool, Value: false},
	})
	results, matched, err := instance.Process(event)
	if err != nil || !matched || len(results) != 1 || results[0].Count != 1 || results[0].Detection == nil {
		t.Fatalf("present empty/zero/false result=%+v matched=%v err=%v", results, matched, err)
	}
}

func TestUniversalEngineWhitelistNoIPLateAndWindowBoundary(t *testing.T) {
	instance, err := NewUniversalEngine([]UniversalRule{{
		ID: "source", Event: "src.event", Window: 5 * time.Second, Threshold: 2, Action: "observe",
		GroupBy: []string{"ip"}, Conditions: []UniversalCondition{{Field: "kind", Operator: "exists"}},
	}}, UniversalOptions{Whitelist: []string{"192.0.2.0/24"}})
	if err != nil {
		t.Fatal(err)
	}
	base := time.Date(2026, 12, 16, 10, 0, 0, 0, time.UTC)
	whitelisted := universalTestEvent(base, "src", "event", "192.0.2.2", map[string]request.TypedField{"kind": {Type: request.FieldString, Value: "security"}})
	if results, matched, err := instance.Process(whitelisted); err != nil || !matched || len(results) != 0 || len(instance.rules[0].groups) != 0 {
		t.Fatalf("whitelisted result=%+v matched=%v groups=%d err=%v", results, matched, len(instance.rules[0].groups), err)
	}
	withoutIP := universalTestEvent(base.Add(time.Second), "src", "event", "", map[string]request.TypedField{"kind": {Type: request.FieldString, Value: "security"}})
	if results, matched, err := instance.Process(withoutIP); err != nil || !matched || len(results) != 0 || len(instance.rules[0].groups) != 0 {
		t.Fatalf("no-IP result=%+v matched=%v groups=%d err=%v", results, matched, len(instance.rules[0].groups), err)
	}
	first := universalTestEvent(base.Add(2*time.Second), "src", "event", "198.51.100.5", map[string]request.TypedField{"kind": {Type: request.FieldString, Value: "security"}})
	if results, matched, err := instance.Process(first); err != nil || !matched || len(results) != 1 || results[0].Count != 1 {
		t.Fatalf("first group result=%+v matched=%v err=%v", results, matched, err)
	}
	boundary := universalTestEvent(base.Add(7*time.Second), "src", "event", "198.51.100.5", map[string]request.TypedField{"kind": {Type: request.FieldString, Value: "security"}})
	if results, matched, err := instance.Process(boundary); err != nil || !matched || len(results) != 1 || results[0].Count != 1 || results[0].Detection != nil {
		t.Fatalf("window boundary result=%+v matched=%v err=%v", results, matched, err)
	}
	late := boundary
	late.Timestamp = base.Add(6 * time.Second)
	if _, _, err := instance.Process(late); err == nil {
		t.Fatal("late event was accepted")
	}
}

func TestUniversalWhitelistDoesNotAdvanceWatermarkAndLiveClockExpires(t *testing.T) {
	instance, err := NewUniversalEngine([]UniversalRule{{
		ID: "source", Event: "src.event", Window: 5 * time.Second, Threshold: 2, Action: "observe",
		GroupBy: []string{"ip"}, Conditions: []UniversalCondition{{Field: "kind", Operator: "exists"}},
	}}, UniversalOptions{Whitelist: []string{"192.0.2.0/24"}, LiveClock: true})
	if err != nil {
		t.Fatal(err)
	}
	base := time.Date(2026, 12, 16, 10, 0, 0, 0, time.UTC)
	regular := universalTestEvent(base.Add(10*time.Second), "src", "event", "198.51.100.8", map[string]request.TypedField{"kind": {Type: request.FieldString, Value: "x"}})
	if _, _, err := instance.Process(regular); err != nil {
		t.Fatal(err)
	}
	whitelisted := universalTestEvent(base.Add(20*time.Second), "src", "event", "192.0.2.8", map[string]request.TypedField{"kind": {Type: request.FieldString, Value: "x"}})
	if _, matched, err := instance.Process(whitelisted); err != nil || !matched {
		t.Fatalf("whitelisted event matched=%v err=%v", matched, err)
	}
	older := universalTestEvent(base.Add(11*time.Second), "src", "event", "198.51.100.8", map[string]request.TypedField{"kind": {Type: request.FieldString, Value: "x"}})
	if _, _, err := instance.Process(older); err != nil {
		t.Fatalf("whitelisted event advanced watermark: %v", err)
	}
	if len(instance.rules[0].groups) == 0 {
		t.Fatal("group disappeared before wall-clock expiry")
	}
	instance.AdvanceWallClock(base.Add(30 * time.Second))
	if len(instance.rules[0].groups) != 0 || instance.rules[0].expiry.Len() != 0 {
		t.Fatalf("idle windows remain after wall clock cleanup: groups=%d expiry=%d", len(instance.rules[0].groups), instance.rules[0].expiry.Len())
	}
}

func TestUniversalEngineSkipsChallengeServiceAndAcceptsSecurityFields(t *testing.T) {
	instance, err := NewUniversalEngine([]UniversalRule{{
		ID: "ssh", Event: "auth.ssh_failed", Window: time.Minute, Threshold: 1, Action: "observe",
		GroupBy: []string{"ip"}, Conditions: []UniversalCondition{{Field: "reason", Operator: "equals", Value: "Failed password"}},
	}}, UniversalOptions{})
	if err != nil {
		t.Fatal(err)
	}
	base := time.Now()
	for _, origin := range []string{"challenge", "service"} {
		event := universalTestEvent(base, "auth", "ssh_failed", "203.0.113.8", map[string]request.TypedField{
			"reason":          {Type: request.FieldString, Value: "Failed password"},
			"response_origin": {Type: request.FieldString, Value: origin},
		})
		if results, matched, err := instance.Process(event); err != nil || matched || len(results) != 0 {
			t.Fatalf("origin %q result=%+v matched=%v err=%v", origin, results, matched, err)
		}
	}
	security := universalTestEvent(base.Add(time.Second), "auth", "ssh_failed", "203.0.113.8", map[string]request.TypedField{
		"reason": {Type: request.FieldString, Value: "Failed password"},
		"user":   {Type: request.FieldString, Value: "demo"},
	})
	results, matched, err := instance.Process(security)
	if err != nil || !matched || len(results) != 1 || results[0].Detection == nil {
		t.Fatalf("security event result=%+v matched=%v err=%v", results, matched, err)
	}
	for index, origin := range []string{"application", "other"} {
		normal := universalTestEvent(base.Add(time.Duration(index+2)*time.Second), "auth", "ssh_failed", "203.0.113.8", map[string]request.TypedField{
			"reason":          {Type: request.FieldString, Value: "Failed password"},
			"response_origin": {Type: request.FieldString, Value: origin},
		})
		if results, matched, err := instance.Process(normal); err != nil || !matched || len(results) != 1 || results[0].Detection == nil {
			t.Fatalf("ordinary origin %q result=%+v matched=%v err=%v", origin, results, matched, err)
		}
	}
}

func TestUniversalEngineRejectsInvalidRulesAndEventTypes(t *testing.T) {
	valid := UniversalRule{ID: "rule", Event: "src.event", Window: time.Second, Threshold: 1, GroupBy: []string{"ip"}, Action: "observe", Conditions: []UniversalCondition{{Field: "kind", Operator: "exists"}}}
	for _, rule := range []UniversalRule{
		{ID: "bad", Event: "src.event", Window: time.Second, Threshold: 1, GroupBy: []string{"method"}, Action: "observe", Conditions: valid.Conditions},
		{ID: "bad", Event: "src.event", Window: time.Second, Threshold: 1, GroupBy: []string{"ip"}, Action: "observe", Conditions: []UniversalCondition{{Field: "kind", Operator: "regex", Value: 42}}},
		{ID: "bad", Event: "src.event", Window: time.Second, Threshold: 1, GroupBy: []string{"ip"}, Action: "observe", Conditions: []UniversalCondition{{Field: "kind", Operator: "unknown"}}},
		{ID: "bad", Event: "src.event", Window: time.Second, Threshold: 1, GroupBy: []string{"ip"}, Action: "InvalidAction", Conditions: valid.Conditions},
		{ID: "bad", Event: "src.event", Window: time.Second, Threshold: 1, GroupBy: []string{"ip"}, Action: "observe", Conditions: []UniversalCondition{{Field: "value", Operator: "equals", Value: math.NaN()}}},
		{ID: "bad", Event: "src.event", Window: time.Second, Threshold: 1, GroupBy: []string{"ip"}, Action: "observe", Conditions: []UniversalCondition{{Field: "value", Operator: "equals", Value: netip.Addr{}}}},
		{ID: "bad", Event: "src.event", Window: time.Second, Threshold: 1, GroupBy: []string{"ip"}, Action: "observe", Conditions: []UniversalCondition{{Field: "value", Operator: "equals", Value: time.Time{}}}},
	} {
		if _, err := NewUniversalEngine([]UniversalRule{rule}, UniversalOptions{}); err == nil {
			t.Errorf("invalid rule was accepted: %+v", rule)
		}
	}
	instance, err := NewUniversalEngine([]UniversalRule{valid}, UniversalOptions{})
	if err != nil {
		t.Fatal(err)
	}
	badEvent := universalTestEvent(time.Now(), "src", "event", "198.51.100.1", map[string]request.TypedField{
		"kind": {Type: request.FieldString, Value: 123},
	})
	if _, _, err := instance.Process(badEvent); err == nil {
		t.Fatal("invalid typed event field was accepted")
	}
}

func TestUniversalEngineMatchesFloatIPAndDatetimeConditions(t *testing.T) {
	observed := time.Date(2026, 12, 16, 10, 0, 0, 123456789, time.FixedZone("test", 3*60*60))
	remoteIP := netip.MustParseAddr("2001:db8::22")
	instance, err := NewUniversalEngine([]UniversalRule{{
		ID: "typed", Event: "src.event", Window: time.Minute, Threshold: 1,
		GroupBy: []string{"ip"}, Action: "observe",
		Conditions: []UniversalCondition{
			{Field: "ratio", Operator: "in", Value: []any{float64(1.25), float64(1.5)}},
			{Field: "remote_ip", Operator: "equals", Value: remoteIP},
			{Field: "observed_at", Operator: "equals", Value: observed},
		},
	}}, UniversalOptions{})
	if err != nil {
		t.Fatal(err)
	}
	event := universalTestEvent(time.Now(), "src", "event", "192.0.2.7", map[string]request.TypedField{
		"ratio":       {Type: request.FieldFloat, Value: 1.5},
		"remote_ip":   {Type: request.FieldIP, Value: remoteIP},
		"observed_at": {Type: request.FieldDateTime, Value: observed.In(time.UTC)},
	})
	results, matched, err := instance.Process(event)
	if err != nil || !matched || len(results) != 1 || results[0].Detection == nil {
		t.Fatalf("typed field result=%+v matched=%v err=%v", results, matched, err)
	}
}

func TestUniversalRuleRevisionsAreDeterministicAndCoverRuleBehavior(t *testing.T) {
	base := []UniversalRule{
		{ID: "zeta", Event: "web.access", Window: time.Minute, Threshold: 3, GroupBy: []string{"ip"}, Action: "challenge", Conditions: []UniversalCondition{{Field: "method", Operator: "equals", Value: "GET"}}},
		{ID: "alpha", Event: "auth.ssh", Window: time.Second, Threshold: 2, GroupBy: []string{"ip"}, Action: "observe", Conditions: []UniversalCondition{{Field: "reason", Operator: "exists"}}},
	}
	first, err := NewUniversalEngine(base, UniversalOptions{})
	if err != nil {
		t.Fatal(err)
	}
	reversed, err := NewUniversalEngine([]UniversalRule{base[1], base[0]}, UniversalOptions{})
	if err != nil {
		t.Fatal(err)
	}
	firstRevisions, reversedRevisions := first.RuleRevisions(), reversed.RuleRevisions()
	if len(firstRevisions) != 2 || firstRevisions[0] != reversedRevisions[0] || firstRevisions[1] != reversedRevisions[1] {
		t.Fatalf("rule revisions depend on insertion order: %v vs %v", firstRevisions, reversedRevisions)
	}
	changed := append([]UniversalRule(nil), base...)
	changed[0].Action = "firewall"
	changedEngine, err := NewUniversalEngine(changed, UniversalOptions{})
	if err != nil {
		t.Fatal(err)
	}
	changedRevisions := changedEngine.RuleRevisions()
	if firstRevisions[0] == changedRevisions[0] && firstRevisions[1] == changedRevisions[1] {
		t.Fatal("changing action did not change a rule revision")
	}
}

func universalTestEvent(timestamp time.Time, source, parser, ip string, fields map[string]request.TypedField) request.UniversalEvent {
	event := request.UniversalEvent{Timestamp: timestamp, SourceID: source, ParserID: parser, Fields: fields}
	if ip != "" {
		address := netip.MustParseAddr(ip)
		event.IP = &address
	}
	return event
}
