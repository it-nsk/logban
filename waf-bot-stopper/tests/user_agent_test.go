// Tests User-Agent groups, matching boundaries, and rule precedence.
package tests

import (
	"testing"

	"waf-script/internal/waf"
)

func TestUserAgentClassify(t *testing.T) {
	policy, err := waf.DefaultBotConfig().Compile()
	if err != nil {
		t.Fatal(err)
	}
	tests := []struct{ ua, want string }{
		{"Mozilla/5.0 (compatible; Googlebot/2.1)", "BSE"},
		{"bInGbOt/2.0", "BSE"},
		{"YandexBot/3.0", "BSE"},
		{"DuckDuckBot/1.1", "BSE"},
		{"GPTBot/1.0", "BAI"},
		{"OAI-SearchBot/1.0", "BAI"},
		{"ChatGPT-User/1.0", "BAI"},
		{"ClaudeBot/1.0", "BAI"},
		{"Claude-SearchBot/1.0", "BAI"},
		{"Claude-User/1.0", "BAI"},
		{"ExampleBot/1.0", "BOT"},
		{"ExampleCrawler/1.0", "BOT"},
		{"ExampleSpider/1.0", "BOT"},
		{"curl/8.0", "BOT"},
		{"Wget/1.0", "BOT"},
		{"python-requests/2.0", "BOT"},
		{"", "BOT"},
		{" \t", "BOT"},
		{"ImitationGooglebot/1.0", "BOT"},
		{"GooglebotPreview/1.0", "BRO"},
		{"Mozilla/5.0 (X11; Linux x86_64) Chrome/125.0.0.0", "BRO"},
	}
	for _, tt := range tests {
		if got := policy.UserAgentClassify(tt.ua); got != tt.want {
			t.Errorf("UserAgentClassify(%q) = %q, want %q", tt.ua, got, tt.want)
		}
	}
}
