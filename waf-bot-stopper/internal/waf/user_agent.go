// This file classifies request User-Agent strings using configured patterns.
package waf

// UserAgentClassify returns a quota group based on the request's declared User-Agent.
func (b BotPolicy) UserAgentClassify(ua string) string {
	for _, group := range [...]string{"BSE", "BAI", "BOT", "BRO"} {
		if b.patterns[group].MatchString(ua) {
			return group
		}
	}
	return "BOT"
}
