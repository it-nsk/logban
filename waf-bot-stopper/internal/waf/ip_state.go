// This file tracks root bursts and active bans for individual client IPs.
package waf

import "time"

// IPState holds the request history and ban for one client address.
type IPState struct {
	lastSeen     time.Time
	requestTimes []time.Time
	nextRequest  int
	blockedUntil time.Time
	blockRule    string
	waitUntil    time.Time
	waitSignal   chan struct{}
	pending      []*pendingRequest
}

// checkBanAndRecordRootRequest runs under the shared state lock with time read inside that lock.
// The path excludes the query string. A nonempty rule means the request is denied.
func (s *IPState) checkBanAndRecordRootRequest(now time.Time, path string, policy IPPolicy) (rule string, banStarted bool) {
	s.lastSeen = now
	if now.Before(s.blockedUntil) {
		return s.blockRule, false
	}
	if !policy.Path.MatchString(path) {
		return "", false
	}
	if s.requestTimes == nil {
		s.requestTimes = make([]time.Time, policy.Threshold-1)
	}
	// Once the ring fills, the next slot holds the oldest of the previous requests.
	oldest := s.requestTimes[s.nextRequest]
	s.requestTimes[s.nextRequest] = now
	s.nextRequest = (s.nextRequest + 1) % len(s.requestTimes)
	if !oldest.IsZero() && oldest.After(now.Add(-policy.Window)) {
		s.blockedUntil = now.Add(policy.BanDuration)
		s.blockRule = "ddos"
		return s.blockRule, true
	}
	return "", false
}
