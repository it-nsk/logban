// Tests per-address root accounting and the DDoS ban lifecycle.
package waf

import (
	"regexp"
	"testing"
	"time"
)

var testIPPolicy = IPPolicy{MaxIPs: 100_000, Observation: time.Second, BanDuration: time.Hour, Threshold: 21, Window: 10 * time.Second, Path: regexp.MustCompile("^/$")}

func TestIPRootBurstBan(t *testing.T) {
	var state IPState
	start := time.Unix(1, 0)
	for i := 0; i < 20; i++ {
		if rule, started := state.checkBanAndRecordRootRequest(start.Add(time.Duration(i)*time.Millisecond), "/", testIPPolicy); rule != "" || started {
			t.Fatalf("root request %d: unexpected refusal %q, ban started %t", i+1, rule, started)
		}
	}
	banTime := start.Add(9 * time.Second)
	if rule, started := state.checkBanAndRecordRootRequest(banTime, "/", testIPPolicy); rule != "ddos" || !started {
		t.Fatalf("21st root request: rule %q, ban started %t", rule, started)
	}
	if !state.requestTimes[0].Equal(banTime) {
		t.Fatal("21st root request was not recorded")
	}
	expiry := banTime.Add(time.Hour)
	if rule, started := state.checkBanAndRecordRootRequest(expiry.Add(-time.Millisecond), "/other", testIPPolicy); rule != "ddos" || started {
		t.Fatalf("request during ban: rule %q, ban started %t", rule, started)
	}
	if rule, started := state.checkBanAndRecordRootRequest(expiry, "/", testIPPolicy); rule != "" || started || !state.lastSeen.Equal(expiry) {
		t.Fatalf("request at ban expiry: rule %q, ban started %t, last seen %v", rule, started, state.lastSeen)
	}
}

func TestIPRootWindowExpiresAndIgnoresOtherPaths(t *testing.T) {
	var state IPState
	start := time.Unix(1, 0)
	for i := 0; i < 20; i++ {
		now := start.Add(time.Duration(i) * time.Millisecond)
		otherRule, otherStarted := state.checkBanAndRecordRootRequest(now, "/other", testIPPolicy)
		rule, started := state.checkBanAndRecordRootRequest(now, "/", testIPPolicy)
		if rule != "" || started || otherRule != "" || otherStarted {
			t.Fatalf("request pair %d: got refusals %q and %q", i+1, otherRule, rule)
		}
	}
	atCutoff := start.Add(10 * time.Second)
	if rule, started := state.checkBanAndRecordRootRequest(atCutoff, "/", testIPPolicy); rule != "" || started {
		t.Fatalf("request with expired oldest timestamp: rule %q, ban started %t", rule, started)
	}
	if rule, started := state.checkBanAndRecordRootRequest(atCutoff, "/", testIPPolicy); rule != "ddos" || !started {
		t.Fatalf("next request after ring wrap: rule %q, ban started %t", rule, started)
	}
}
