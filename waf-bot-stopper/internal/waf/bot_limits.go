// This file applies per-group quotas over configured rolling windows.
package waf

import (
	"fmt"
	"regexp"
	"strconv"
	"strings"
	"time"
)

// BotConfig holds the bot rules read from JSON.
type BotConfig struct {
	Enabled    bool              `json:"bot_limits"`
	Windows    []int             `json:"bot_rps_windows"`
	Limits     map[string][]int  `json:"bot_rps_limits"`
	Patterns   map[string]string `json:"bot_ua_patterns"`
	RetryAfter int               `json:"bot_retry_after"`
}

func DefaultBotConfig() BotConfig {
	return BotConfig{
		Windows: []int{1, 3, 10},
		Limits:  map[string][]int{"BOT": {2, 8, 30}, "BAI": {5, 20, 75}, "BSE": {15, 60, 225}},
		Patterns: map[string]string{
			"BSE": `(?i)\b(?:Googlebot|bingbot|YandexBot|DuckDuckBot)\b`,
			"BAI": `(?i)\b(?:GPTBot|OAI-SearchBot|ChatGPT-User|ClaudeBot|Claude-SearchBot|Claude-User)\b`,
			"BOT": `(?i)^\s*$|\b(?:[a-z0-9._-]*(?:bot|crawler|spider)|curl|wget|python-requests)\b`,
			"BRO": ".*",
		},
		RetryAfter: 60,
	}
}

// BotPolicy contains the validated runtime bot rules.
type BotPolicy struct {
	windows    []time.Duration
	groups     map[string]*botHistory
	patterns   map[string]*regexp.Regexp
	retryAfter string
}

type botHistory struct {
	limits []int
	times  []time.Time
	next   int
	used   int
}

func (cfg BotConfig) Compile() (BotPolicy, error) {
	policy := BotPolicy{
		groups:     make(map[string]*botHistory, 3),
		patterns:   make(map[string]*regexp.Regexp, 4),
		retryAfter: strconv.Itoa(cfg.RetryAfter),
	}
	if cfg.RetryAfter <= 0 {
		return BotPolicy{}, fmt.Errorf("bot_retry_after must be positive")
	}
	if len(cfg.Windows) == 0 {
		return BotPolicy{}, fmt.Errorf("bot_rps_windows must contain at least one window")
	}
	for i, seconds := range cfg.Windows {
		if seconds <= 0 || uint64(seconds) > uint64((1<<63-1)/time.Second) || (i > 0 && seconds <= cfg.Windows[i-1]) {
			return BotPolicy{}, fmt.Errorf("bot_rps_windows must contain positive seconds in ascending order")
		}
		policy.windows = append(policy.windows, time.Duration(seconds)*time.Second)
	}
	if len(cfg.Limits) != 3 || len(cfg.Patterns) != 4 {
		return BotPolicy{}, fmt.Errorf("bot_rps_limits requires BOT, BAI, BSE; bot_ua_patterns also requires BRO")
	}
	for _, group := range [...]string{"BSE", "BAI", "BOT", "BRO"} {
		pattern := cfg.Patterns[group]
		re, err := regexp.Compile(pattern)
		if pattern == "" || err != nil {
			return BotPolicy{}, fmt.Errorf("bot_ua_patterns.%s must be a nonempty regular expression: %q", group, pattern)
		}
		policy.patterns[group] = re
		if group == "BRO" {
			continue
		}
		limits := cfg.Limits[group]
		if len(limits) != len(policy.windows) {
			return BotPolicy{}, fmt.Errorf("bot_rps_limits.%s must provide one quota per window", group)
		}
		size := 0
		for _, count := range limits {
			if count < 1 || count > 100_000 {
				return BotPolicy{}, fmt.Errorf("bot_rps_limits.%s quotas must be between 1 and 100000", group)
			}
			size = max(size, count)
		}
		policy.groups[group] = &botHistory{limits: limits, times: make([]time.Time, size)}
	}
	return policy, nil
}

// check counts every eligible attempt, including attempts refused by an earlier window.
func (b *BotPolicy) check(group string, now time.Time) string {
	history := b.groups[group]
	if history == nil {
		return ""
	}
	size := len(history.times)
	denied := ""
	for i, window := range b.windows {
		limit := history.limits[i]
		oldest := (history.next + size - limit) % size
		if history.used >= limit && history.times[oldest].After(now.Add(-window)) {
			denied = "rate." + strings.ToLower(group)
			break
		}
	}
	history.times[history.next] = now
	history.next = (history.next + 1) % size
	history.used = min(history.used+1, size)
	return denied
}
