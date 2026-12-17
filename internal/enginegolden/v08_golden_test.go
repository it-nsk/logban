package enginegolden

import (
	"net/netip"
	"testing"
	"time"

	"github.com/it-nsk/logban/internal/engine"
	"github.com/it-nsk/logban/internal/request"
)

func TestV08GoldenSlidingWindowThresholdAndBoundary(t *testing.T) {
	instance, err := engine.NewLegacyEngine([]engine.LegacyRule{{
		ID: "homepage", PathRegex: `^/$`, Window: 5 * time.Second,
		Threshold: 3, GroupBy: engine.GroupByIP,
	}})
	if err != nil {
		t.Fatal(err)
	}
	base := time.Date(2026, 12, 16, 10, 0, 0, 0, time.UTC)
	cases := []struct {
		offset     time.Duration
		wantCount  int
		wantDetect bool
	}{
		{offset: 0, wantCount: 1},
		{offset: time.Second, wantCount: 2},
		{offset: 4 * time.Second, wantCount: 3, wantDetect: true},
		// The event exactly five seconds old is removed at the left boundary.
		{offset: 5 * time.Second, wantCount: 3, wantDetect: true},
	}
	for index, tc := range cases {
		evaluations, err := instance.Process(goldenEvent(base.Add(tc.offset), "198.51.100.40", "GET", "/", ""))
		if err != nil {
			t.Fatalf("event %d: %v", index, err)
		}
		if len(evaluations) != 1 {
			t.Fatalf("event %d: evaluations=%d, want 1", index, len(evaluations))
		}
		evaluation := evaluations[0]
		if evaluation.Count != tc.wantCount || (evaluation.Detection != nil) != tc.wantDetect {
			t.Errorf("event %d at +%s: count=%d detection=%v; want count=%d detection=%v", index, tc.offset, evaluation.Count, evaluation.Detection != nil, tc.wantCount, tc.wantDetect)
		}
		if evaluation.RuleID != "homepage" || evaluation.GroupField != engine.GroupByIP || evaluation.GroupValue != "198.51.100.40" {
			t.Errorf("event %d grouping = rule %q field %q value %q", index, evaluation.RuleID, evaluation.GroupField, evaluation.GroupValue)
		}
	}
}

func TestV08GoldenGETDefaultAndExplicitMethods(t *testing.T) {
	baseRule := engine.LegacyRule{ID: "login", PathRegex: `^/login$`, Window: time.Minute, Threshold: 1, GroupBy: engine.GroupByIP}
	legacy, err := engine.NewLegacyEngine([]engine.LegacyRule{baseRule})
	if err != nil {
		t.Fatal(err)
	}
	post := goldenEvent(time.Date(2026, 12, 16, 10, 1, 0, 0, time.UTC), "198.51.100.41", "POST", "/login", "")
	if evaluations, err := legacy.Process(post); err != nil || len(evaluations) != 0 {
		t.Fatalf("POST under legacy default: evaluations=%+v err=%v", evaluations, err)
	}
	baseRule.Methods = []string{"POST"}
	explicit, err := engine.NewLegacyEngine([]engine.LegacyRule{baseRule})
	if err != nil {
		t.Fatal(err)
	}
	evaluations, err := explicit.Process(post)
	if err != nil || len(evaluations) != 1 || evaluations[0].Detection == nil {
		t.Fatalf("POST under explicit method: evaluations=%+v err=%v", evaluations, err)
	}
	get := goldenEvent(post.Timestamp.Add(time.Second), "198.51.100.41", "GET", "/login", "")
	if evaluations, err := legacy.Process(get); err != nil || len(evaluations) != 1 || evaluations[0].Detection == nil {
		t.Fatalf("GET under legacy default: evaluations=%+v err=%v", evaluations, err)
	}
}

func TestV08GoldenRuleWhitelistDoesNotAffectOtherRule(t *testing.T) {
	instance, err := engine.NewLegacyEngine([]engine.LegacyRule{
		{ID: "trusted", PathRegex: `^/$`, Window: 5 * time.Second, Threshold: 2, GroupBy: engine.GroupByIP, IgnoreIPs: []string{"198.51.100.0/24"}},
		{ID: "all", PathRegex: `^/$`, Window: 5 * time.Second, Threshold: 2, GroupBy: engine.GroupByIP},
	})
	if err != nil {
		t.Fatal(err)
	}
	base := time.Date(2026, 12, 16, 10, 2, 0, 0, time.UTC)
	for index := 0; index < 2; index++ {
		evaluations, matched, err := instance.ProcessWithMatch(goldenEvent(base.Add(time.Duration(index)*time.Second), "198.51.100.42", "GET", "/", ""))
		if err != nil || !matched || len(evaluations) != 1 {
			t.Fatalf("trusted event %d: evaluations=%+v matched=%v err=%v", index, evaluations, matched, err)
		}
		if evaluations[0].RuleID != "all" || evaluations[0].Count != index+1 {
			t.Errorf("trusted event %d evaluation=%+v", index, evaluations[0])
		}
		if (evaluations[0].Detection != nil) != (index == 1) {
			t.Errorf("trusted event %d detection=%v", index, evaluations[0].Detection != nil)
		}
	}
}

func TestV08GoldenResponseOriginAndLateEvents(t *testing.T) {
	instance, err := engine.NewLegacyEngine([]engine.LegacyRule{{ID: "http", PathRegex: `^/$`, Window: time.Minute, Threshold: 1, GroupBy: engine.GroupByIP}})
	if err != nil {
		t.Fatal(err)
	}
	base := time.Date(2026, 12, 16, 10, 3, 0, 0, time.UTC)
	for _, origin := range []string{"challenge", "service"} {
		event := goldenEvent(base, "198.51.100.43", "GET", "/", "")
		event.ResponseOrigin = origin
		if evaluations, matched, err := instance.ProcessWithMatch(event); err != nil || matched || len(evaluations) != 0 {
			t.Fatalf("origin %q: evaluations=%+v matched=%v err=%v", origin, evaluations, matched, err)
		}
	}
	application := goldenEvent(base.Add(time.Second), "198.51.100.43", "GET", "/", "")
	application.ResponseOrigin = "application"
	if evaluations, matched, err := instance.ProcessWithMatch(application); err != nil || !matched || len(evaluations) != 1 || evaluations[0].Count != 1 {
		t.Fatalf("application origin: evaluations=%+v matched=%v err=%v", evaluations, matched, err)
	}
	late := goldenEvent(base, "198.51.100.43", "GET", "/", "")
	if evaluations, matched, err := instance.ProcessWithMatch(late); err == nil || !matched || len(evaluations) != 0 {
		t.Fatalf("late event: evaluations=%+v matched=%v err=%v", evaluations, matched, err)
	}
}

func TestV08GoldenGroupingAndQueryFilters(t *testing.T) {
	instance, err := engine.NewLegacyEngine([]engine.LegacyRule{{
		ID: "query", PathRegex: `^/search$`, QueryRegex: `(?i)union(?:%20|\+)select`,
		Statuses: []int{403}, Window: time.Minute, Threshold: 2, GroupBy: engine.GroupByUserAgent,
	}})
	if err != nil {
		t.Fatal(err)
	}
	base := time.Date(2026, 12, 16, 10, 4, 0, 0, time.UTC)
	for index, ip := range []string{"198.51.100.44", "203.0.113.44"} {
		event := goldenEvent(base.Add(time.Duration(index)*time.Second), ip, "GET", "/search", "q=UNION%20SELECT")
		event.Status = 403
		event.UserAgent = "same-agent"
		evaluations, err := instance.Process(event)
		if err != nil || len(evaluations) != 1 {
			t.Fatalf("query event %d: evaluations=%+v err=%v", index, evaluations, err)
		}
		if evaluations[0].Count != index+1 || evaluations[0].GroupValue != "same-agent" {
			t.Errorf("query event %d grouping=%+v", index, evaluations[0])
		}
		if (evaluations[0].Detection != nil) != (index == 1) {
			t.Errorf("query event %d detection=%v", index, evaluations[0].Detection != nil)
		}
	}
}

func goldenEvent(timestamp time.Time, ip, method, path, rawQuery string) request.LegacyEvent {
	return request.LegacyEvent{
		Timestamp: timestamp, IP: netip.MustParseAddr(ip), Method: method,
		Path: path, RawQuery: rawQuery, Status: 200, UserAgent: "golden-agent",
	}
}
