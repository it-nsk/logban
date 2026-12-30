// This file limits bot attempts over rolling one-, three-, and ten-second windows.
package waf

import "time"

const botLimitHistory = 225 // Largest bot quota across all groups and windows.

type botLimits struct {
	times [3][botLimitHistory]time.Time
	next  [3]int
	used  [3]int
}

// check counts every eligible attempt, including attempts refused by an earlier window.
func (b *botLimits) check(group string, now time.Time) string {
	index := -1
	limits := [3]int{}
	rule := ""
	switch group {
	case "BOT":
		index, limits, rule = 0, [3]int{2, 8, 30}, "rate.bot"
	case "BAI":
		index, limits, rule = 1, [3]int{5, 20, 75}, "rate.bai"
	case "BSE":
		index, limits, rule = 2, [3]int{15, 60, 225}, "rate.bse"
	default:
		return ""
	}

	denied := ""
	for i, window := range [...]time.Duration{time.Second, 3 * time.Second, 10 * time.Second} {
		limit := limits[i]
		oldest := (b.next[index] + botLimitHistory - limit) % botLimitHistory
		if b.used[index] >= limit && b.times[index][oldest].After(now.Add(-window)) {
			denied = rule
			break
		}
	}
	b.times[index][b.next[index]] = now
	b.next[index] = (b.next[index] + 1) % botLimitHistory
	if b.used[index] < botLimitHistory {
		b.used[index]++
	}
	return denied
}
