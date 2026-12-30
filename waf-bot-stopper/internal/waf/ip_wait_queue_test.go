// Tests shared wait deadlines, queue limits, cancellation, and ban wakeups.
package waf

import (
	"context"
	"testing"
	"testing/synctest"
	"time"
)

func TestIPTableSharedWait(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		table := ipTable{policy: testIPPolicy}
		ip := [4]byte{192, 0, 2, 1}
		deadline := time.Now().Add(time.Second)
		table.checkIPAndRecordRequest(ip, "/")
		time.Sleep(time.Second / 2)
		table.checkIPAndRecordRequest(ip, "/")
		state := table.knownIP[ip]
		if !state.waitUntil.Equal(deadline) {
			t.Fatalf("shared deadline = %v, want %v", state.waitUntil, deadline)
		}
		next := state.nextRequest
		for i := 0; i < 2; i++ {
			if rule, err := table.waitAndCheckRateLimits(t.Context(), ip, "BRO"); rule != "" || err != nil || !time.Now().Equal(deadline) {
				t.Fatalf("wait %d: rule=%q err=%v time=%v", i+1, rule, err, time.Now())
			}
		}
		if state.nextRequest != next || len(state.pending) != 0 || table.waiting != 0 {
			t.Fatal("waiting changed root accounting or did not release its slot")
		}
	})
}

func TestIPTableWaiterCaps(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ip := [4]byte{192, 0, 2, 1}
		for _, counts := range [][2]int{{20, 20}, {0, 1_000}} {
			state := &IPState{waitUntil: time.Now().Add(time.Second), pending: make([]*pendingRequest, counts[0])}
			table := ipTable{policy: testIPPolicy, knownIP: map[[4]byte]*IPState{ip: state}, waiting: counts[1]}
			if rule, err := table.waitAndCheckRateLimits(t.Context(), ip, "BRO"); rule != "capacity.queue" || err != nil {
				t.Fatalf("cap at %v: rule=%q err=%v", counts, rule, err)
			}
			if len(state.pending) != counts[0] || table.waiting != counts[1] {
				t.Fatalf("overflow at %v changed slot counts", counts)
			}
		}
	})
}

func TestIPTableWaitCancellationAndBan(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		table := ipTable{policy: testIPPolicy}
		ip := [4]byte{192, 0, 2, 1}
		for i := 0; i < testIPPolicy.Threshold-1; i++ {
			table.checkIPAndRecordRequest(ip, "/")
		}
		type outcome struct {
			rule string
			err  error
		}
		start := func(ctx context.Context) <-chan outcome {
			result := make(chan outcome, 1)
			go func() {
				rule, err := table.waitAndCheckRateLimits(ctx, ip, "BRO")
				result <- outcome{rule, err}
			}()
			return result
		}
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		cancelled := start(ctx)
		synctest.Wait()
		state := table.knownIP[ip]
		if len(state.pending) != 1 || table.waiting != 1 {
			t.Fatal("request did not enter the wait queue")
		}
		state.lastSeen = time.Now().Add(-knownIPIdleTTL)
		table.reapIdle()
		if table.knownIP[ip] != state {
			t.Fatal("idle cleanup removed an IP with pending waiters")
		}
		cancel()
		if got := <-cancelled; got.err != context.Canceled || got.rule != "" {
			t.Fatalf("cancelled wait: rule=%q err=%v", got.rule, got.err)
		}
		if rule, err := table.waitAndCheckRateLimits(ctx, ip, "BRO"); rule != "" || err != context.Canceled {
			t.Fatalf("already cancelled: rule=%q err=%v", rule, err)
		}
		if len(state.pending) != 0 || table.waiting != 0 || state.waitSignal != nil {
			t.Fatal("cancellation did not clear the empty queue")
		}
		first, second := start(t.Context()), start(t.Context())
		synctest.Wait()
		if len(state.pending) != 2 || table.waiting != 2 {
			t.Fatal("requests did not enter the wait queue after cancellation")
		}
		banTime := time.Now()
		if rule, started := table.checkIPAndRecordRequest(ip, "/"); rule != "ddos" || !started {
			t.Fatalf("ban trigger: rule=%q started=%t", rule, started)
		}
		for _, result := range []<-chan outcome{first, second} {
			if got := <-result; got.rule != "ddos" || got.err != nil || !time.Now().Equal(banTime) {
				t.Fatalf("ban wakeup: rule=%q err=%v time=%v", got.rule, got.err, time.Now())
			}
		}
		if len(state.pending) != 0 || table.waiting != 0 {
			t.Fatal("ban did not free the remaining slots")
		}
		if rule, err := table.waitAndCheckRateLimits(t.Context(), ip, "BRO"); rule != "ddos" || err != nil {
			t.Fatalf("already banned: rule=%q err=%v", rule, err)
		}
	})
}

func TestIPTableBotFIFO(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		limits, err := DefaultBotConfig().Compile()
		if err != nil {
			t.Fatal(err)
		}
		table := ipTable{policy: testIPPolicy, botLimits: limits}
		ip := [4]byte{192, 0, 2, 1}
		table.checkIPAndRecordRequest(ip, "/asset")
		var results [3]chan string
		for i := range results {
			results[i] = make(chan string, 1)
			go func() {
				rule, _ := table.waitAndCheckRateLimits(t.Context(), ip, "BOT")
				results[i] <- rule
			}()
			synctest.Wait()
		}
		for i, want := range []string{"", "", "rate.bot"} {
			if got := <-results[i]; got != want {
				t.Fatalf("queued request %d: got %q, want %q", i, got, want)
			}
		}
	})
}
