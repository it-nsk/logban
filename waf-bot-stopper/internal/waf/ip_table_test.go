// Tests bounded IP state, concurrent bans, and idle cleanup.
package waf

import (
	"testing"
	"time"
)

func TestIPTableConcurrentBanIsolation(t *testing.T) {
	table := ipTable{policy: testIPPolicy}
	const requests = 24
	ip := [4]byte{192, 0, 2, 1}
	start := make(chan struct{})
	type result struct {
		rule    string
		started bool
	}
	results := make(chan result, requests)
	for i := 0; i < requests; i++ {
		go func() {
			<-start
			rule, started := table.checkIPAndRecordRequest(ip, "/")
			results <- result{rule, started}
		}()
	}
	close(start)
	allowed, denied, bans := 0, 0, 0
	for i := 0; i < requests; i++ {
		r := <-results
		if r.started {
			bans++
		}
		switch r.rule {
		case "":
			allowed++
		case "ddos":
			denied++
		default:
			t.Fatalf("unexpected rule %q", r.rule)
		}
	}
	if allowed != 20 || denied != 4 || bans != 1 {
		t.Fatalf("got allowed=%d denied=%d bans=%d", allowed, denied, bans)
	}
	if rule, started := table.checkIPAndRecordRequest([4]byte{192, 0, 2, 2}, "/"); rule != "" || started {
		t.Fatalf("ban leaked to another IP: rule=%q started=%t", rule, started)
	}
	if len(table.knownIP) != 2 {
		t.Fatalf("got %d IP states, want 2", len(table.knownIP))
	}
}

func TestIPTableCapacity(t *testing.T) {
	const maxIPs = 2
	shared := &IPState{lastSeen: time.Now()}
	table := ipTable{policy: testIPPolicy, knownIP: make(map[[4]byte]*IPState, maxIPs)}
	table.policy.MaxIPs = maxIPs
	for i := 0; i < maxIPs; i++ {
		table.knownIP[[4]byte{10, byte(i >> 16), byte(i >> 8), byte(i)}] = shared
	}
	if rule, _ := table.checkIPAndRecordRequest([4]byte{10, 0, 0, 0}, "/asset"); rule != "" {
		t.Fatalf("existing IP at capacity got %q", rule)
	}
	if rule, started := table.checkIPAndRecordRequest([4]byte{203, 0, 113, 1}, "/asset"); rule != "capacity.ip" || started {
		t.Fatalf("new IP at capacity: rule=%q started=%t", rule, started)
	}
	if len(table.knownIP) != maxIPs {
		t.Fatalf("got %d IP states, want %d", len(table.knownIP), maxIPs)
	}
}

func TestIPTableExpiryAndActiveBan(t *testing.T) {
	now := time.Now()
	old := now.Add(-knownIPIdleTTL - time.Second)
	idle, prune, active := [4]byte{192, 0, 2, 1}, [4]byte{192, 0, 2, 2}, [4]byte{192, 0, 2, 3}
	stale := &IPState{lastSeen: old}
	blocked := &IPState{lastSeen: old, blockedUntil: now.Add(time.Hour), blockRule: "ddos"}
	table := ipTable{policy: testIPPolicy, knownIP: map[[4]byte]*IPState{idle: stale, active: blocked}}
	if rule, started := table.checkIPAndRecordRequest(idle, "/asset"); rule != "" || started || table.knownIP[idle] == stale {
		t.Fatalf("idle lookup: rule=%q started=%t", rule, started)
	}
	table.knownIP[prune] = &IPState{lastSeen: old}
	table.reapIdle()
	if _, ok := table.knownIP[prune]; ok || table.knownIP[active] != blocked {
		t.Fatal("reaper retained the idle state or removed the active ban")
	}
	if rule, started := table.checkIPAndRecordRequest(active, "/asset"); rule != "ddos" || started {
		t.Fatalf("active ban after reaping: rule=%q started=%t", rule, started)
	}
}
