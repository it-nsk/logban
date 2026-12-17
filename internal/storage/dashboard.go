package storage

import (
	"context"
	"database/sql"
	"fmt"

	"sort"
	"time"
)

type TrafficPoint struct {
	Time                int64   `json:"time"`
	Interval            int64   `json:"interval"`
	Requests            int64   `json:"requests"`
	Matched             int64   `json:"matched"`
	Bytes               int64   `json:"bytes"`
	KnownRows           int64   `json:"known_rows"`
	Detections          int64   `json:"detections"`
	ResponseTimeMinMS   int64   `json:"response_time_min_ms"`
	ResponseTimeAvgMS   float64 `json:"response_time_avg_ms"`
	ResponseTimeMaxMS   int64   `json:"response_time_max_ms"`
	ResponseTimeRows    int64   `json:"response_time_rows"`
	ResponseTimeTotalMS int64   `json:"response_time_total_ms"`
}
type DashboardDetection struct {
	ID         int64  `json:"id"`
	SourceID   string `json:"source_id"`
	EventID    string `json:"event_id"`
	FieldsJSON string `json:"fields_json"`
	IsVoid     *bool  `json:"is_void"`
	EventTime  string `json:"event_time"`
	RecordedAt int64  `json:"recorded_at"`
	Rule       string `json:"rule"`
	GroupBy    string `json:"group_by"`
	Group      string `json:"group"`
	IP         string `json:"ip"`
	UserAgent  string `json:"user_agent"`
	Method     string `json:"method"`
	Path       string `json:"path"`
	RawQuery   string `json:"raw_query"`
	Protocol   string `json:"protocol"`
	RawEvent   string `json:"raw_event"`
	Reason     string `json:"reason"`
	Status     int64  `json:"status"`
	Count      int64  `json:"count"`
	WindowMS   int64  `json:"window_ms"`
	Threshold  int64  `json:"threshold"`
}
type DashboardBlock struct {
	IP          string `json:"ip"`
	Rule        string `json:"rule"`
	Action      string `json:"action"`
	StartedAt   int64  `json:"started_at"`
	StartedAtMS int64  `json:"started_at_ms"`
	ExpiresAt   int64  `json:"expires_at"`
	Origin      string `json:"origin"`
	Active      bool   `json:"active"`
	DetectionID int64  `json:"detection_id,omitempty"`
}
type RuleDetectionPoint struct {
	Rule     string `json:"rule"`
	SourceID string `json:"source_id"`
	Time     int64  `json:"time"`
	Count    int64  `json:"count"`
}
type Dashboard struct {
	From           int64                `json:"from"`
	To             int64                `json:"to"`
	UpdatedAt      int64                `json:"updated_at"`
	Points         []TrafficPoint       `json:"points"`
	SourcePoints   []SourceTraffic      `json:"source_points"`
	RulePoints     []RuleDetectionPoint `json:"rule_points"`
	Detections     []DashboardDetection `json:"detections"`
	Blocks         []DashboardBlock     `json:"blocks"`
	DetectionCount int64                `json:"detection_count"`
	BlockCount     int64                `json:"block_count"`
	NextBefore     int64                `json:"next_before"`
}

type dashboardFirewallKey struct {
	ip, rule string
	started  int64
}

// DetectionPage contains one bounded page of detections for the dashboard journal.
type DetectionPage struct {
	Detections []DashboardDetection `json:"detections"`
	NextBefore int64                `json:"next_before"`
}

type SourceTraffic struct {
	SourceID string         `json:"source_id"`
	Points   []TrafficPoint `json:"points"`
}

// Dashboard returns a consistent, bounded snapshot. Traffic is aggregated across all sources.
// Detections are events, not proof that an enforcement action was applied.
func (r *Reader) Dashboard(ctx context.Context, from, to time.Time, before int64, limit int) (Dashboard, error) {
	// Clamp broad UI requests to the period actually observed. Besides avoiding
	// empty tails, this keeps historical dashboards bounded by real data.
	var first, last sql.NullInt64
	if err := r.db.QueryRowContext(ctx, `SELECT MIN(t),MAX(t) FROM (SELECT bucket_start_unix t FROM traffic_samples_by_source UNION ALL SELECT event_time_unix_ns / 1000000000 t FROM detections)`).Scan(&first, &last); err != nil {
		return Dashboard{}, err
	}
	if first.Valid && last.Valid {
		if from.Unix() < first.Int64 && to.Unix() > first.Int64 {
			from = time.Unix(first.Int64, 0)
		}
	}
	d := Dashboard{From: from.Unix(), To: to.Unix(), UpdatedAt: time.Now().Unix(), Points: []TrafficPoint{}, SourcePoints: []SourceTraffic{}, RulePoints: []RuleDetectionPoint{}, Detections: []DashboardDetection{}, Blocks: []DashboardBlock{}}
	span := d.To - d.From
	if d.From < 0 || span < 15 || limit < 1 || limit > 1000 || before < 0 {
		return d, fmt.Errorf("range must be at least 15 seconds; limit 1–1000; cursor nonnegative")
	}
	// Keep short periods at the native 15-second resolution, while retaining
	// enough detail for historical investigation instead of forcing every long
	// range into only 600 coarse buckets.
	step := int64(15)
	switch {
	case span <= 6*60*60:
		step = 15
	case span <= 2*24*60*60:
		step = 60
	case span <= 14*24*60*60:
		step = 5 * 60
	case span <= 62*24*60*60:
		step = 15 * 60
	case span <= 180*24*60*60:
		step = 60 * 60
	default:
		step = 6 * 60 * 60
	}
	tx, err := r.db.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return d, err
	}
	defer tx.Rollback()
	points := map[int64]*TrafficPoint{}
	// Emit missing intervals explicitly; no requests were recorded in those intervals.
	for bucket := d.From / step * step; bucket < d.To; bucket += step {
		points[bucket] = &TrafficPoint{Time: bucket, Interval: step}
	}
	sourceBuckets := map[string]map[int64]*TrafficPoint{}
	sourceRows, err := tx.QueryContext(ctx, `SELECT source_id,(bucket_start_unix / ?) * ?,SUM(requests),SUM(matched_requests),SUM(response_bytes),SUM(known_response_byte_rows)
		FROM traffic_samples_by_source WHERE bucket_start_unix>=? AND bucket_start_unix<? GROUP BY 1,2 ORDER BY 1,2`, step, step, d.From, d.To)
	if err != nil {
		return d, err
	}
	for sourceRows.Next() {
		var sourceID string
		var p TrafficPoint
		if err := sourceRows.Scan(&sourceID, &p.Time, &p.Requests, &p.Matched, &p.Bytes, &p.KnownRows); err != nil {
			sourceRows.Close()
			return d, err
		}
		p.Interval = step
		if sourceBuckets[sourceID] == nil {
			sourceBuckets[sourceID] = make(map[int64]*TrafficPoint)
			for bucket := d.From / step * step; bucket < d.To; bucket += step {
				sourceBuckets[sourceID][bucket] = &TrafficPoint{Time: bucket, Interval: step}
			}
		}
		copy := p
		sourceBuckets[sourceID][p.Time] = &copy
	}
	if err := sourceRows.Err(); err != nil {
		sourceRows.Close()
		return d, err
	}
	if err := sourceRows.Close(); err != nil {
		return d, err
	}
	sourceDetectionRows, err := tx.QueryContext(ctx, `SELECT log_source,((event_time_unix_ns / 1000000000) / ?) * ?,COUNT(*)
		FROM detections WHERE event_time_unix_ns>=? AND event_time_unix_ns<? GROUP BY 1,2 ORDER BY 1,2`, step, step, from.UnixNano(), to.UnixNano())
	if err != nil {
		return d, err
	}
	for sourceDetectionRows.Next() {
		var sourceID string
		var bucket, count int64
		if err := sourceDetectionRows.Scan(&sourceID, &bucket, &count); err != nil {
			sourceDetectionRows.Close()
			return d, err
		}
		if sourceBuckets[sourceID] == nil {
			sourceBuckets[sourceID] = make(map[int64]*TrafficPoint)
			for bucketStart := d.From / step * step; bucketStart < d.To; bucketStart += step {
				sourceBuckets[sourceID][bucketStart] = &TrafficPoint{Time: bucketStart, Interval: step}
			}
		}
		if point := sourceBuckets[sourceID][bucket]; point != nil {
			point.Detections = count
		}
	}
	if err := sourceDetectionRows.Err(); err != nil {
		sourceDetectionRows.Close()
		return d, err
	}
	if err := sourceDetectionRows.Close(); err != nil {
		return d, err
	}
	ruleDetectionRows, err := tx.QueryContext(ctx, `SELECT rule_id,log_source,((event_time_unix_ns / 1000000000) / ?) * ?,COUNT(*)
		FROM detections WHERE event_time_unix_ns>=? AND event_time_unix_ns<? GROUP BY 1,2,3 ORDER BY 1,2,3`, step, step, from.UnixNano(), to.UnixNano())
	if err != nil {
		return d, err
	}
	for ruleDetectionRows.Next() {
		var point RuleDetectionPoint
		if err := ruleDetectionRows.Scan(&point.Rule, &point.SourceID, &point.Time, &point.Count); err != nil {
			ruleDetectionRows.Close()
			return d, err
		}
		point.Time = max(point.Time, d.From)
		d.RulePoints = append(d.RulePoints, point)
	}
	if err := ruleDetectionRows.Err(); err != nil {
		ruleDetectionRows.Close()
		return d, err
	}
	if err := ruleDetectionRows.Close(); err != nil {
		return d, err
	}
	for sourceID, buckets := range sourceBuckets {
		source := SourceTraffic{SourceID: sourceID, Points: make([]TrafficPoint, 0, len(buckets))}
		for bucket := d.From / step * step; bucket < d.To; bucket += step {
			p := *buckets[bucket]
			start := max(bucket, d.From)
			end := min(bucket+step, d.To)
			p.Time = start
			p.Interval = end - start
			source.Points = append(source.Points, p)
		}
		d.SourcePoints = append(d.SourcePoints, source)
	}
	sort.Slice(d.SourcePoints, func(i, j int) bool { return d.SourcePoints[i].SourceID < d.SourcePoints[j].SourceID })
	rows, err := tx.QueryContext(ctx, `SELECT (t.bucket_start_unix / ?) * ?, SUM(t.requests),SUM(t.matched_requests),SUM(t.response_bytes),SUM(t.known_response_byte_rows),COALESCE(MIN(r.min_ms),0),CASE WHEN SUM(r.rows)>0 THEN CAST(SUM(r.total_ms) AS REAL)/SUM(r.rows) ELSE 0 END,COALESCE(MAX(r.max_ms),0),COALESCE(SUM(r.rows),0),COALESCE(SUM(r.total_ms),0)
		FROM traffic_samples t LEFT JOIN (SELECT bucket_start_unix,MIN(min_ms) min_ms,MAX(max_ms) max_ms,SUM(total_ms) total_ms,SUM(rows) rows FROM response_time_samples GROUP BY bucket_start_unix) r ON r.bucket_start_unix=t.bucket_start_unix WHERE t.bucket_start_unix>=? AND t.bucket_start_unix<? GROUP BY 1 ORDER BY 1`, step, step, d.From, d.To)
	if err != nil {
		return d, err
	}
	for rows.Next() {
		var p TrafficPoint
		if err := rows.Scan(&p.Time, &p.Requests, &p.Matched, &p.Bytes, &p.KnownRows, &p.ResponseTimeMinMS, &p.ResponseTimeAvgMS, &p.ResponseTimeMaxMS, &p.ResponseTimeRows, &p.ResponseTimeTotalMS); err != nil {
			rows.Close()
			return d, err
		}
		p.Interval = step
		points[p.Time] = &p
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return d, err
	}
	rows.Close()
	rows, err = tx.QueryContext(ctx, `SELECT ((event_time_unix_ns / 1000000000) / ?) * ?,COUNT(*) FROM detections WHERE event_time_unix_ns>=? AND event_time_unix_ns<? GROUP BY 1`, step, step, from.UnixNano(), to.UnixNano())
	if err != nil {
		return d, err
	}
	for rows.Next() {
		var bucket, n int64
		if err := rows.Scan(&bucket, &n); err != nil {
			rows.Close()
			return d, err
		}
		if p := points[bucket]; p != nil {
			p.Detections = n
		}
		d.DetectionCount += n
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return d, err
	}
	rows.Close()
	for bucket := d.From / step * step; bucket < d.To; bucket += step {
		p := *points[bucket]
		start := max(bucket, d.From)
		end := min(bucket+step, d.To)
		p.Time = start
		p.Interval = end - start
		d.Points = append(d.Points, p)
	}
	query := `SELECT id,source_id,event_id,fields_json,is_void,event_time_text,recorded_at_unix_ms,rule_id,grouping_id,group_values_json,trigger_ip,trigger_user_agent,method,path,raw_query,protocol,raw_event,reason,status,request_count,window_millis,threshold FROM detections WHERE event_time_unix_ns>=? AND event_time_unix_ns<?`
	args := []any{from.UnixNano(), to.UnixNano()}
	if before > 0 {
		query += ` AND id<?`
		args = append(args, before)
	}
	query += ` ORDER BY id DESC LIMIT ?`
	args = append(args, limit+1)
	rows, err = tx.QueryContext(ctx, query, args...)
	if err != nil {
		return d, err
	}
	for rows.Next() {
		var v DashboardDetection
		var isVoid sql.NullBool
		if err := rows.Scan(&v.ID, &v.SourceID, &v.EventID, &v.FieldsJSON, &isVoid, &v.EventTime, &v.RecordedAt, &v.Rule, &v.GroupBy, &v.Group, &v.IP, &v.UserAgent, &v.Method, &v.Path, &v.RawQuery, &v.Protocol, &v.RawEvent, &v.Reason, &v.Status, &v.Count, &v.WindowMS, &v.Threshold); err != nil {
			rows.Close()
			return d, err
		}
		if isVoid.Valid {
			value := isVoid.Bool
			v.IsVoid = &value
		}
		d.Detections = append(d.Detections, v)
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return d, err
	}
	rows.Close()
	if len(d.Detections) > limit {
		d.Detections = d.Detections[:limit]
		d.NextBefore = d.Detections[limit-1].ID
	}
	if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM active_blocks WHERE expires_at_unix_ms>?`, d.UpdatedAt*1000).Scan(&d.BlockCount); err != nil {
		return d, err
	}
	blocks, err := queryBlockHistory(ctx, tx, time.Unix(d.UpdatedAt, 0), 1000)
	if err != nil {
		return d, err
	}
	// Keep dashboards from older writers complete during a rolling upgrade:
	// a lease that predates the journal is still visible even when it was added
	// after this process opened its database connection.
	active, err := queryActiveBlocks(ctx, tx, time.Unix(d.UpdatedAt, 0), 1000)
	if err != nil {
		return d, err
	}
	activeByHistoryKey := make(map[dashboardFirewallKey]struct{}, len(active))
	for _, b := range active {
		activeByHistoryKey[dashboardFirewallKey{ip: b.IP.String(), rule: b.RuleID, started: b.StartedAt.UnixMilli()}] = struct{}{}
	}
	historyKeys := make(map[dashboardFirewallKey]struct{}, len(blocks))
	for _, b := range blocks {
		key := dashboardFirewallKey{ip: b.IP.String(), rule: b.RuleID, started: b.StartedAt.UnixMilli()}
		isActive := false
		switch b.Action {
		case "soft_block", "challenge":
			isActive = b.activeChallenge
		case "dry_run", "void", "observe":
			// void and dry_run are records of observation, never active leases.
		default:
			_, isActive = activeByHistoryKey[key]
			historyKeys[key] = struct{}{}
		}
		d.Blocks = append(d.Blocks, DashboardBlock{IP: b.IP.String(), Rule: b.RuleID, Action: b.Action, StartedAt: b.StartedAt.Unix(), StartedAtMS: b.StartedAt.UnixMilli(), ExpiresAt: b.ExpiresAt.Unix(), Origin: b.Origin, Active: isActive, DetectionID: b.DetectionID})
	}
	for _, b := range active {
		key := dashboardFirewallKey{ip: b.IP.String(), rule: b.RuleID, started: b.StartedAt.UnixMilli()}
		if _, ok := historyKeys[key]; ok {
			continue
		}
		action := "block"
		if b.Origin == "external" {
			action = "external"
		}
		d.Blocks = append(d.Blocks, DashboardBlock{IP: b.IP.String(), Rule: b.RuleID, Action: action, StartedAt: b.StartedAt.Unix(), StartedAtMS: b.StartedAt.UnixMilli(), ExpiresAt: b.ExpiresAt.Unix(), Origin: b.Origin, Active: true})
	}
	return d, tx.Commit()
}
