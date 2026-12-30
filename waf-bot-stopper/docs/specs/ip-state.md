# IP state and initial wait

Status: implemented locally. Idle maintenance runs once a minute.

The [first rollout](bgtweb-first-rollout.md) uses a one-second initial delay and releases eligible requests without UA quotas by default.

## Goal

Protect the process and bound pending client work using a shared IP table.

## Data/API Contracts

Use a `map[[4]byte]*IPState` keyed by four-byte IPv4 addresses. Each state includes last seen time, shared wait deadline, the last 20 timestamps for the path `/`, block deadline and rule, notification, and pending requests. Use a one-second initial wait, 30-minute idle TTL, 100,000 IP entries, 20 per-IP waiters, and 1,000 waiters across the process.

A new IP shares one deadline with all its initial arrivals. Ignore query parameters when identifying `/`. Account for each unblocked root request once before any wait. The 21st request with 20 previous timestamps strictly newer than the 10-second cutoff starts a one-hour `ddos` ban. The initiating and blocked requests receive 503. Issue the firewall action once per ban.

## Edge Cases

- A timestamp exactly at the cutoff is expired.
- A full table returns `503 capacity.ip` for a new IP. A full queue returns `503 capacity.queue`. Both decisions leave the IP unbanned. Evaluate an existing IP's root burst before its queue limit.
- Expire the requested state on lookup and sweep other idle entries during periodic maintenance, outside the per-request path.
- Cancelled waiters release capacity. Idle cleanup cannot evict an active ban or a state with pending waiters. Bans expire at their deadlines.
- Do not hold the state mutex during a wait or firewall action. Use bounded per-IP history and idle maintenance with amortized O(1) RAM work per request. A ban wakes K waiters in O(K).

## File-by-File Plan

Use `internal/waf/ip_state.go` and `ip_state_test.go` for individual IP state, `ip_table.go` and `ip_table_test.go` for the shared map and idle cleanup, and `ip_wait_queue.go` and `ip_wait_queue_test.go` for the initial delay, queue bounds, cancellation, and ban wakeup. Test wakeup and expiry without double accounting.
