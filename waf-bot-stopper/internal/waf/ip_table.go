// This file manages the bounded, shared table of IPv4 client states.
package waf

import (
	"regexp"
	"sync"
	"time"
)

const knownIPIdleTTL = 30 * time.Minute

// IPPolicy holds the validated IP table and DDoS settings.
type IPPolicy struct {
	MaxIPs      int
	Observation time.Duration
	BanDuration time.Duration
	Threshold   int
	Window      time.Duration
	Path        *regexp.Regexp
}

type ipTable struct {
	policy    IPPolicy
	mutex     sync.Mutex
	knownIP   map[[4]byte]*IPState
	waiting   int
	botLimits BotPolicy
}

// checkIPAndRecordRequest finds the IP state, checks its ban, and records root requests.
func (t *ipTable) checkIPAndRecordRequest(ip [4]byte, path string) (rule string, banStarted bool) {
	t.mutex.Lock()

	now := time.Now()
	state := t.knownIP[ip]
	if state != nil && state.idleExpired(now) {
		delete(t.knownIP, ip)
		state = nil
	}
	if state == nil {
		if len(t.knownIP) >= t.policy.MaxIPs {
			t.mutex.Unlock()
			return "capacity.ip", false
		}
		if t.knownIP == nil {
			t.knownIP = make(map[[4]byte]*IPState)
		}
		state = &IPState{waitUntil: now.Add(t.policy.Observation)}
		t.knownIP[ip] = state
	}
	rule, banStarted = state.checkBanAndRecordRootRequest(now, path, t.policy)
	var signal chan struct{}
	if banStarted {
		signal = t.resolveWaitQueueLocked(state, now)
	}
	t.mutex.Unlock()
	if signal != nil {
		close(signal)
	}
	return rule, banStarted
}

// reapIdle removes expired states during periodic maintenance, independent of request volume.
func (t *ipTable) reapIdle() {
	t.mutex.Lock()
	defer t.mutex.Unlock()

	now := time.Now()
	for ip, state := range t.knownIP {
		if state.idleExpired(now) {
			delete(t.knownIP, ip)
		}
	}
}

func (s *IPState) idleExpired(now time.Time) bool {
	return len(s.pending) == 0 && now.Sub(s.lastSeen) >= knownIPIdleTTL && !now.Before(s.blockedUntil)
}
