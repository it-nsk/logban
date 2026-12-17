package storage

import (
	"context"
	"net/netip"
	"path/filepath"
	"testing"
	"time"

	"github.com/it-nsk/logban/internal/engine"
	"github.com/it-nsk/logban/internal/request"
)

func TestV08GoldenDetectionAndActionHistory(t *testing.T) {
	path := filepath.Join(t.TempDir(), "v08-golden.sqlite")
	store, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	ctx := context.Background()
	when := time.Date(2026, 12, 16, 10, 5, 6, 123456789, time.UTC)
	ip := netip.MustParseAddr("198.51.100.50")
	event := request.LegacyEvent{
		Timestamp: when, IP: ip, Method: "GET", Path: "/search", RawQuery: "q=union%20select",
		Protocol: "HTTP/1.1", Status: 403, UserAgent: "v08-golden-agent",
		RawLine: `198.51.100.50 - - [16/Dec/2026:10:05:06 +0000] "GET /search?q=union%20select HTTP/1.1" 403 91 "-" "v08-golden-agent"`,
	}
	detection := engine.LegacyDetection{
		RuleID: "search-signature", LogSource: "web", GroupField: engine.GroupByIP,
		GroupValue: ip.String(), EventTimestamp: when, Count: 4, Window: 10 * time.Second,
		Threshold: 4, Reason: "query signature matched",
	}
	detectionID, err := store.RecordLegacyDetectionID(ctx, detection, event)
	if err != nil {
		t.Fatal(err)
	}
	var gotSource, gotEventTime, gotGrouping, gotGroupValues string
	var gotIP, gotAgent, gotMethod, gotPath, gotQuery, gotProtocol, gotRaw, gotReason string
	var gotStatus, gotCount, gotWindow, gotThreshold int64
	err = store.db.QueryRowContext(ctx, `SELECT log_source,event_time_text,grouping_id,group_values_json,
		trigger_ip,trigger_user_agent,method,path,raw_query,protocol,raw_event,reason,status,request_count,window_millis,threshold
		FROM detections WHERE id=?`, detectionID).Scan(
		&gotSource, &gotEventTime, &gotGrouping, &gotGroupValues, &gotIP, &gotAgent,
		&gotMethod, &gotPath, &gotQuery, &gotProtocol, &gotRaw, &gotReason,
		&gotStatus, &gotCount, &gotWindow, &gotThreshold,
	)
	if err != nil {
		t.Fatal(err)
	}
	if gotSource != "web" || gotEventTime != when.Format(time.RFC3339Nano) || gotGrouping != "ip" || gotGroupValues != `["198.51.100.50"]` {
		t.Errorf("detection identity = source %q time %q grouping %q values %q", gotSource, gotEventTime, gotGrouping, gotGroupValues)
	}
	if gotIP != ip.String() || gotAgent != event.UserAgent || gotMethod != event.Method || gotPath != event.Path || gotQuery != event.RawQuery || gotProtocol != event.Protocol || gotRaw != event.RawLine {
		t.Errorf("stored request = ip %q agent %q method %q path %q query %q protocol %q raw %q", gotIP, gotAgent, gotMethod, gotPath, gotQuery, gotProtocol, gotRaw)
	}
	if gotReason != detection.Reason || gotStatus != 403 || gotCount != 4 || gotWindow != 10000 || gotThreshold != 4 {
		t.Errorf("stored detection outcome = reason %q status %d count %d window %d threshold %d", gotReason, gotStatus, gotCount, gotWindow, gotThreshold)
	}

	started := when.Add(time.Second).Truncate(time.Millisecond)
	expires := started.Add(2 * time.Minute)
	if err := store.RecordBlockWithActionForDetection(ctx, ip, detection.RuleID, "nftables", started, expires, detectionID); err != nil {
		t.Fatal(err)
	}
	observedIP := netip.MustParseAddr("203.0.113.50")
	if err := store.RecordObservedBlock(ctx, observedIP, "observe-only", started, started.Add(time.Minute)); err != nil {
		t.Fatal(err)
	}
	active, err := store.UnexpiredBlocks(ctx, started)
	if err != nil {
		t.Fatal(err)
	}
	if len(active) != 1 || active[0].IP != ip || !active[0].StartedAt.Equal(started) || !active[0].ExpiresAt.Equal(expires) {
		t.Fatalf("current leases = %+v, want only the nftables lease", active)
	}
	active, err = store.UnexpiredBlocks(ctx, expires)
	if err != nil || len(active) != 0 {
		t.Fatalf("lease at exact expiry = %+v err=%v, want none", active, err)
	}

	reader, err := OpenReader(path)
	if err != nil {
		t.Fatal(err)
	}
	defer reader.Close()
	dashboard, err := reader.Dashboard(ctx, when.Add(-time.Minute), started.Add(4*time.Minute), 0, 100)
	if err != nil {
		t.Fatal(err)
	}
	if len(dashboard.Detections) != 1 || dashboard.Detections[0].ID != detectionID || dashboard.Detections[0].RawEvent != event.RawLine {
		t.Fatalf("detection history = %+v", dashboard.Detections)
	}
	if len(dashboard.Blocks) != 2 {
		t.Fatalf("action history = %+v, want nftables and dry_run entries", dashboard.Blocks)
	}
	byRule := map[string]DashboardBlock{}
	for _, block := range dashboard.Blocks {
		byRule[block.Rule] = block
	}
	if byRule[detection.RuleID].Action != "nftables" || byRule[detection.RuleID].DetectionID != detectionID || byRule[detection.RuleID].ExpiresAt != expires.Unix() {
		t.Errorf("firewall history projection = %+v", byRule[detection.RuleID])
	}
	if byRule["observe-only"].Action != "dry_run" || byRule["observe-only"].Active {
		t.Errorf("observation history projection = %+v", byRule["observe-only"])
	}
}
