// This file connects trusted Nginx requests to WAF checks and responses.
package waf

import (
	"net/http"
	"net/netip"
	"strings"
	"time"
)

type Handler struct {
	table     ipTable
	stats     requestStats
	allowlist []netip.Prefix
	onBan     func(netip.Addr, time.Duration)
	botLimits bool
}

func NewHandler(allowlist []netip.Prefix, onBan func(netip.Addr, time.Duration), botLimits bool) *Handler {
	return &Handler{
		allowlist: allowlist,
		onBan:     onBan,
		botLimits: botLimits,
		stats:     requestStats{startedAt: time.Now()},
	}
}

func (h *Handler) ReapIdle() { h.table.reapIdle() }

func (h *Handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	switch {
	case r.URL.Path == "/stat":
		if r.Method != http.MethodGet {
			w.Header().Set("Allow", http.MethodGet)
			http.Error(w, "Method Not Allowed", http.StatusMethodNotAllowed)
			return
		}
		active := make(map[string]time.Time)
		h.table.mutex.Lock()
		now := time.Now()
		for ip, state := range h.table.knownIP {
			if now.Before(state.blockedUntil) {
				active[netip.AddrFrom4(ip).String()] = state.blockedUntil
			}
		}
		h.table.mutex.Unlock()
		h.stats.serveHTTP(w, r, active)
		return
	case r.URL.Path != "/check":
		http.NotFound(w, r)
		return
	}

	ip, _ := netip.ParseAddr(r.Header.Get("X-WAF-Client-IP"))
	ip = ip.Unmap()
	path := r.Header.Get("X-WAF-Path")
	event := h.stats.start(ip)
	if !ip.Is4() || !strings.HasPrefix(path, "/") {
		h.stats.finish(event, "400", "metadata", false)
		http.Error(w, "Invalid WAF metadata", http.StatusBadRequest)
		return
	}
	for _, prefix := range h.allowlist {
		if prefix.Contains(ip) {
			h.stats.finish(event, "PASS", "", false)
			w.Header().Set("X-Accel-Redirect", "@waf_php")
			w.WriteHeader(http.StatusOK)
			return
		}
	}

	rule, banStarted := h.table.checkIPAndRecordRequest(ip.As4(), path)
	if rule == "" {
		group := "BRO"
		if h.botLimits {
			group = UserAgentClassify(r.UserAgent())
		}
		var err error
		rule, err = h.table.waitAndCheckRateLimits(r.Context(), ip.As4(), group)
		if err != nil {
			h.stats.finish(event, "cancelled", "", false)
			return
		}
	}
	switch {
	case rule == "":
		h.stats.finish(event, "PASS", "", false)
		w.Header().Set("X-Accel-Redirect", "@waf_php")
		w.WriteHeader(http.StatusOK)
	case strings.HasPrefix(rule, "rate."):
		h.stats.finish(event, "429", rule, false)
		w.Header().Set("Retry-After", "60")
		http.Error(w, "Too Many Requests", http.StatusTooManyRequests)
	default:
		h.stats.finish(event, "503", rule, banStarted)
		if banStarted && h.onBan != nil {
			h.onBan(ip, ddosBanDuration)
		}
		http.Error(w, "Service Unavailable", http.StatusServiceUnavailable)
	}
}
