package waf

import (
	"net/netip"
	"testing"
	"time"
)

func TestRequestStatsHalfOpenRangeAndOutcomes(t *testing.T) {
	now := time.Now()
	stats := requestStats{startedAt: now.Add(-time.Hour), banDuration: 37 * time.Second}
	ip1, ip2 := netip.MustParseAddr("192.0.2.1"), netip.MustParseAddr("192.0.2.2")
	id1 := stats.start(ip1)
	id2 := stats.start(ip2)
	id3 := stats.start(ip1)
	stats.start(netip.Addr{})
	id5 := stats.start(netip.Addr{})
	stats.finish(id1, "503", "ddos", true)
	stats.finish(id2, "PASS", "", false)
	stats.finish(id3, "cancelled", "", false)
	stats.finish(id5, "400", "metadata", false)
	stats.mutex.Lock()
	from, to := stats.entries[0].arrived, stats.entries[2].arrived
	pendingAt, invalidAt := stats.entries[3].arrived, stats.entries[4].arrived
	stats.mutex.Unlock()
	active := map[string]time.Time{ip1.String(): now.Add(time.Hour), ip2.String(): now.Add(-time.Second)}
	report := stats.snapshot(from, to, now.Add(time.Second), active)
	if report.Total != 2 || report.Outcomes["503"] != 1 || report.Outcomes["PASS"] != 1 || report.NewBanCount != 1 {
		t.Fatalf("range report: total=%d outcomes=%v new bans=%d", report.Total, report.Outcomes, report.NewBanCount)
	}
	if report.Partial || report.Pending != 0 || report.Cancelled != 0 || report.ActiveBanCount != 1 {
		t.Fatalf("range details: partial=%t pending=%d cancelled=%d active=%d", report.Partial, report.Pending, report.Cancelled, report.ActiveBanCount)
	}
	if len(report.TopPass) != 1 || report.TopPass[0].IP != ip2.String() || len(report.TopRefusals) != 1 || report.TopRefusals[0].IP != ip1.String() {
		t.Fatalf("IP rankings: pass=%v refusals=%v", report.TopPass, report.TopRefusals)
	}
	if len(report.NewBans) != 1 || report.NewBans[0].IP != ip1.String() || report.NewBans[0].ExpiresAt.Sub(report.NewBans[0].StartedAt) != 37*time.Second {
		t.Fatalf("ban detail: %+v", report.NewBans)
	}
	stats.mutex.Lock()
	pending := stats.entries[3].outcome == ""
	stats.mutex.Unlock()
	if !pending {
		t.Fatal("unfinished request was not retained as pending")
	}
	end := stats.snapshot(pendingAt, pendingAt.Add(time.Second), now.Add(time.Second), nil)
	end = stats.snapshot(pendingAt, invalidAt.Add(time.Nanosecond), now.Add(time.Second), nil)
	if end.Total != 2 || end.Pending != 1 || end.Outcomes["400"] != 1 || len(end.TopTotal) != 0 {
		t.Fatalf("pending/invalid report: total=%d pending=%d outcomes=%v top=%v", end.Total, end.Pending, end.Outcomes, end.TopTotal)
	}
}

func TestRequestStatsRetainsNewest100000(t *testing.T) {
	startedAt := time.Now()
	stats := requestStats{startedAt: startedAt}
	ip := netip.MustParseAddr("192.0.2.1")
	from := startedAt.Add(-time.Second)
	first := stats.start(ip)
	for i := 0; i < requestStatsCapacity; i++ {
		stats.start(ip)
	}
	stats.finish(first, "PASS", "", false)
	report := stats.snapshot(from, time.Now().Add(time.Second), time.Now().Add(time.Second), nil)
	if report.Retained != requestStatsCapacity || report.Total != requestStatsCapacity || !report.Partial {
		t.Fatalf("retention: retained=%d total=%d partial=%t", report.Retained, report.Total, report.Partial)
	}
	if report.Pending != requestStatsCapacity || len(report.TopPass) != 0 || len(report.TopTotal) != 1 {
		t.Fatalf("ring state: pending=%d pass=%v total=%v", report.Pending, report.TopPass, report.TopTotal)
	}
	if observed, err := time.Parse(time.RFC3339Nano, report.ObservedFrom); err != nil || !observed.After(from) {
		t.Fatalf("observed coverage did not advance after overwrite: %s (%v)", report.ObservedFrom, err)
	}
}
