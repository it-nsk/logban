// This file classifies request User-Agent strings for admission quotas.
package waf

import (
	"regexp"
	"strings"
)

var (
	searchAgent = regexp.MustCompile(`(?i)\b(?:Googlebot|bingbot|YandexBot|DuckDuckBot)\b`)
	aiAgent     = regexp.MustCompile(`(?i)\b(?:GPTBot|OAI-SearchBot|ChatGPT-User|ClaudeBot|Claude-SearchBot|Claude-User)\b`)
	otherAgent  = regexp.MustCompile(`(?i)\b(?:[a-z0-9._-]*(?:bot|crawler|spider)|curl|wget|python-requests)\b`)
)

// UserAgentClassify returns a quota group based on the request's declared User-Agent.
func UserAgentClassify(ua string) string {
	switch {
	case searchAgent.MatchString(ua):
		return "BSE"
	case aiAgent.MatchString(ua):
		return "BAI"
	case strings.TrimSpace(ua) == "" || otherAgent.MatchString(ua):
		return "BOT"
	default:
		return "BRO"
	}
}
