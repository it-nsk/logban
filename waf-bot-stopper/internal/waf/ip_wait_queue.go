// This file manages initial delay, bounded wait queues, and priority admission.
package waf

import (
	"context"
	"slices"
	"time"
)

const (
	initialWait     = time.Second // Delay shared by requests to the same new IP.
	maxIPWaiters    = 20          // Maximum pending requests for one IP.
	maxTotalWaiters = 1_000       // Maximum pending requests across all IPs.
)

type pendingRequest struct {
	ctx   context.Context
	group string
	rule  string
	ready bool
}

// waitAndCheckRateLimits makes the final admission decision after IP accounting and scan checks.
func (t *ipTable) waitAndCheckRateLimits(ctx context.Context, ip [4]byte, group string) (rule string, err error) {
	t.mutex.Lock()
	if err := ctx.Err(); err != nil {
		t.mutex.Unlock()
		return "", err
	}

	state := t.knownIP[ip]
	now := time.Now()
	if state == nil || !now.Before(state.waitUntil) || now.Before(state.blockedUntil) {
		signal := t.resolveWaitQueueLocked(state, now)
		rule = t.checkFinalRuleLocked(state, now, group)
		t.mutex.Unlock()
		if signal != nil {
			close(signal)
		}
		return rule, nil
	}
	if len(state.pending) >= maxIPWaiters || t.waiting >= maxTotalWaiters {
		t.mutex.Unlock()
		return "capacity.queue", nil
	}
	if state.waitSignal == nil {
		state.waitSignal = make(chan struct{})
	}
	request := &pendingRequest{ctx: ctx, group: group}
	state.pending = append(state.pending, request)
	signal, deadline := state.waitSignal, state.waitUntil
	t.waiting++
	t.mutex.Unlock()

	timer := time.NewTimer(time.Until(deadline))
	defer timer.Stop()
	select {
	case <-signal:
	case <-timer.C:
	case <-ctx.Done():
	}

	t.mutex.Lock()
	var completed chan struct{}
	if !request.ready {
		if ctx.Err() != nil {
			index := slices.Index(state.pending, request)
			state.pending = slices.Delete(state.pending, index, index+1)
			t.waiting--
			if len(state.pending) == 0 {
				state.waitSignal = nil
			}
		} else {
			completed = t.resolveWaitQueueLocked(state, time.Now())
		}
	}
	rule = request.rule
	t.mutex.Unlock()
	if completed != nil {
		close(completed)
	}
	if err := ctx.Err(); err != nil {
		return "", err
	}
	return rule, nil
}

// resolveWaitQueueLocked resolves the batch in group order with FIFO ties.
// The caller closes the returned signal after releasing the mutex.
func (t *ipTable) resolveWaitQueueLocked(state *IPState, now time.Time) chan struct{} {
	if state == nil || len(state.pending) == 0 {
		return nil
	}
	for _, group := range [...]string{"BRO", "BSE", "BAI", "BOT"} {
		for _, request := range state.pending {
			if request.group == group {
				request.ready = true
				if request.ctx.Err() == nil {
					request.rule = t.checkFinalRuleLocked(state, now, request.group)
				}
			}
		}
	}
	signal := state.waitSignal
	t.waiting -= len(state.pending)
	state.pending, state.waitSignal = nil, nil
	return signal
}

func (t *ipTable) checkFinalRuleLocked(state *IPState, now time.Time, group string) string {
	if state != nil && now.Before(state.blockedUntil) {
		return state.blockRule
	}
	return t.botLimits.check(group, now)
}
