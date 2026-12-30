// This file retains bounded request outcomes and serves interval statistics.
package waf

import (
	"encoding/json"
	"net/http"
	"net/netip"
	"sort"
	"sync"
	"time"
)

const requestStatsCapacity = 100_000

type requestRecord struct {
	id         uint64
	arrived    time.Time
	finishedAt time.Time
	ip         netip.Addr
	outcome    string
	rule       string
	banStarted bool
}

type requestStats struct {
	banDuration time.Duration
	mutex       sync.Mutex
	entries     []requestRecord
	nextID      uint64
	startedAt   time.Time
}

type IPStat struct {
	IP       string `json:"ip"`
	Total    int    `json:"total"`
	Pass     int    `json:"pass"`
	Refusals int    `json:"refusals"`
}

type banEvent struct {
	IP        string    `json:"ip"`
	StartedAt time.Time `json:"started_at"`
	ExpiresAt time.Time `json:"expires_at"`
}

type activeBan struct {
	IP        string    `json:"ip"`
	ExpiresAt time.Time `json:"expires_at"`
}

type RequestStatsReport struct {
	From           string         `json:"from"`
	To             string         `json:"to"`
	ObservedFrom   string         `json:"observed_from"`
	ObservedTo     string         `json:"observed_to"`
	Partial        bool           `json:"partial"`
	Retained       int            `json:"retained"`
	Total          int            `json:"total"`
	Outcomes       map[string]int `json:"outcomes"`
	Rules          map[string]int `json:"rules"`
	Pending        int            `json:"pending"`
	Cancelled      int            `json:"cancelled"`
	NewBanCount    int            `json:"new_ban_count"`
	NewBans        []banEvent     `json:"new_bans"`
	ActiveBanCount int            `json:"active_ban_count"`
	ActiveBans     []activeBan    `json:"active_bans"`
	TopTotal       []IPStat       `json:"top_total"`
	TopPass        []IPStat       `json:"top_pass"`
	TopRefusals    []IPStat       `json:"top_refusals"`
}

func (s *requestStats) start(ip netip.Addr) uint64 {
	s.mutex.Lock()
	defer s.mutex.Unlock()
	now := time.Now()
	if s.startedAt.IsZero() {
		s.startedAt = now
	}
	s.nextID++
	if ip.IsValid() {
		ip = ip.Unmap()
	}
	record := requestRecord{id: s.nextID, arrived: now, ip: ip}
	index := int((record.id - 1) % requestStatsCapacity)
	if len(s.entries) < requestStatsCapacity {
		s.entries = append(s.entries, record)
	} else {
		s.entries[index] = record
	}
	return record.id
}

func (s *requestStats) finish(id uint64, outcome, rule string, banStarted bool) {
	s.mutex.Lock()
	defer s.mutex.Unlock()
	if id == 0 {
		return
	}
	index := int((id - 1) % requestStatsCapacity)
	if index >= len(s.entries) || s.entries[index].id != id {
		return
	}
	s.entries[index].outcome = outcome
	s.entries[index].rule = rule
	s.entries[index].banStarted = banStarted
	s.entries[index].finishedAt = time.Now()
}

func (s *requestStats) serveHTTP(w http.ResponseWriter, r *http.Request, activeBans map[string]time.Time) {
	from, err := time.Parse(time.RFC3339, r.URL.Query().Get("from"))
	if err != nil {
		http.Error(w, "invalid from time", http.StatusBadRequest)
		return
	}
	to, err := time.Parse(time.RFC3339, r.URL.Query().Get("to"))
	if err != nil || !from.Before(to) {
		http.Error(w, "invalid to time", http.StatusBadRequest)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	if err := json.NewEncoder(w).Encode(s.snapshot(from, to, time.Now(), activeBans)); err != nil {
		http.Error(w, "unable to encode statistics", http.StatusInternalServerError)
	}
}

func (s *requestStats) snapshot(from, to, now time.Time, activeBans map[string]time.Time) RequestStatsReport {
	s.mutex.Lock()
	entries := append([]requestRecord(nil), s.entries...)
	startedAt, overwritten := s.startedAt, s.nextID > requestStatsCapacity
	s.mutex.Unlock()

	response := RequestStatsReport{
		From: from.Format(time.RFC3339Nano), To: to.Format(time.RFC3339Nano),
		Outcomes: make(map[string]int), Rules: make(map[string]int), Retained: len(entries),
	}
	observedFrom := from
	if startedAt.IsZero() {
		startedAt = now
	}
	if from.Before(startedAt) {
		observedFrom = startedAt
		response.Partial = true
	}
	observedTo := minTime(to, now)
	if to.After(now) {
		response.Partial = true
	}
	counts := make(map[string]IPStat)
	var oldest time.Time
	for _, record := range entries {
		if oldest.IsZero() || record.arrived.Before(oldest) {
			oldest = record.arrived
		}
		if record.arrived.Before(from) || !record.arrived.Before(to) {
			continue
		}
		response.Total++
		outcome := record.outcome
		if outcome == "" {
			outcome = "pending"
		}
		response.Outcomes[outcome]++
		if outcome == "pending" {
			response.Pending++
		}
		if outcome == "cancelled" {
			response.Cancelled++
		}
		if record.rule != "" {
			response.Rules[record.rule]++
		}
		if record.banStarted {
			at := record.finishedAt
			response.NewBans = append(response.NewBans, banEvent{
				IP: record.ip.String(), StartedAt: at, ExpiresAt: at.Add(s.banDuration),
			})
		}
		if !record.ip.IsValid() {
			continue
		}
		address := record.ip.String()
		ip := counts[address]
		ip.IP = address
		ip.Total++
		if outcome == "PASS" {
			ip.Pass++
		}
		if outcome == "400" || outcome == "429" || outcome == "503" {
			ip.Refusals++
		}
		counts[ip.IP] = ip
	}
	response.NewBanCount = len(response.NewBans)
	sort.Slice(response.NewBans, func(i, j int) bool {
		return response.NewBans[i].StartedAt.Before(response.NewBans[j].StartedAt)
	})
	if overwritten && !from.After(oldest) {
		observedFrom = maxTime(observedFrom, oldest)
		response.Partial = true
	}
	if observedTo.Before(observedFrom) {
		observedFrom = observedTo
		response.Partial = true
	}
	for ip, until := range activeBans {
		if until.After(now) {
			response.ActiveBans = append(response.ActiveBans, activeBan{IP: ip, ExpiresAt: until})
		}
	}
	sort.Slice(response.ActiveBans, func(i, j int) bool { return response.ActiveBans[i].IP < response.ActiveBans[j].IP })
	response.ActiveBanCount = len(response.ActiveBans)
	rank := func(value func(IPStat) int) []IPStat {
		items := make([]IPStat, 0, len(counts))
		for _, ip := range counts {
			if value(ip) > 0 {
				items = append(items, ip)
			}
		}
		sort.Slice(items, func(i, j int) bool {
			left, right := value(items[i]), value(items[j])
			if left == right {
				return items[i].IP < items[j].IP
			}
			return left > right
		})
		if len(items) > 20 {
			items = items[:20]
		}
		return items
	}
	response.TopTotal = rank(func(ip IPStat) int { return ip.Total })
	response.TopPass = rank(func(ip IPStat) int { return ip.Pass })
	response.TopRefusals = rank(func(ip IPStat) int { return ip.Refusals })
	response.ObservedFrom = observedFrom.Format(time.RFC3339Nano)
	response.ObservedTo = observedTo.Format(time.RFC3339Nano)
	return response
}

func minTime(a, b time.Time) time.Time {
	if a.Before(b) {
		return a
	}
	return b
}

func maxTime(a, b time.Time) time.Time {
	if a.After(b) {
		return a
	}
	return b
}
