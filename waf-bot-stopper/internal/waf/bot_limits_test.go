package waf

import (
	"testing"
	"time"
)

func TestBotLimitsCaps(t *testing.T) {
	for _, tc := range []struct {
		group string
		cap   int
		rule  string
	}{{"BOT", 2, "rate.bot"}, {"BAI", 5, "rate.bai"}, {"BSE", 15, "rate.bse"}} {
		t.Run(tc.group, func(t *testing.T) {
			limits, err := DefaultBotConfig().Compile()
			if err != nil {
				t.Fatal(err)
			}
			start := time.Now()
			for i := 0; i < tc.cap; i++ {
				if got := limits.check(tc.group, start); got != "" {
					t.Fatalf("attempt %d refused: %s", i+1, got)
				}
			}
			if got := limits.check(tc.group, start); got != tc.rule {
				t.Fatalf("over limit = %q, want %q", got, tc.rule)
			}
		})
	}
}

func TestBotLimitsGroupsAndRollingExpiry(t *testing.T) {
	limits, err := DefaultBotConfig().Compile()
	if err != nil {
		t.Fatal(err)
	}
	start := time.Now()
	for i := 0; i < 2; i++ {
		if got := limits.check("BOT", start); got != "" {
			t.Fatalf("BOT attempt %d refused: %s", i+1, got)
		}
	}
	if got := limits.check("BOT", start); got != "rate.bot" {
		t.Fatalf("BOT over limit = %q", got)
	}
	if got := limits.check("BAI", start); got != "" {
		t.Fatalf("independent BAI group refused: %s", got)
	}
	if got := limits.check("BRO", start); got != "" {
		t.Fatalf("BRO should be exempt: %s", got)
	}
	if got := limits.check("BOT", start.Add(time.Second)); got != "" {
		t.Fatalf("exact one-second expiry = %q", got)
	}
	if got := limits.check("BOT", start.Add(3*time.Second)); got != "" {
		t.Fatalf("exact three-second expiry = %q", got)
	}
	if got := limits.check("BOT", start.Add(10*time.Second)); got != "" {
		t.Fatalf("exact ten-second expiry = %q", got)
	}
}

func TestBotLimitsLongerWindowsCountDeniedAttempts(t *testing.T) {
	for _, tc := range []struct {
		name  string
		count int
		pause time.Duration
	}{
		{"three seconds", 8, time.Second},
		{"ten seconds", 30, 4 * time.Second},
	} {
		t.Run(tc.name, func(t *testing.T) {
			limits, err := DefaultBotConfig().Compile()
			if err != nil {
				t.Fatal(err)
			}
			start := time.Now()
			for i := 0; i < tc.count; i++ {
				limits.check("BOT", start)
			}
			if got := limits.check("BOT", start.Add(tc.pause)); got != "rate.bot" {
				t.Fatalf("after burst and pause = %q, want rate.bot", got)
			}
		})
	}
}
