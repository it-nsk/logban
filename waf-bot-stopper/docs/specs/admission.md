# Admission and RPS

Status: implemented locally. The `-bot-limits` option enables the bot quotas.

The [first rollout](bgtweb-first-rollout.md) uses the DDoS checks by default.

## Goal

Limit admitted PHP requests and report recent admission rates.

## Data/API Contracts

With bot limits enabled, apply rolling windows of one, three, and ten seconds. BSE caps are 15, 60, and 225, BAI caps are 5, 20, and 75, and BOT caps are 2, 8, and 30. There is no overall rate cap. BRO is exempt from rate caps. Count attempts, including quota refusals, under the same mutex that rechecks bans. Count completed outcomes in the RAM request statistics.

## Edge Cases

Return 429 with `rate.bse`, `rate.bai`, or `rate.bot` and `Retry-After: 60`. When an IP's initial wait expires, resolve its ready queue in BRO, BSE, BAI, BOT order with FIFO ties. Resolve the existing queue before requests that arrive at or after the deadline. Requests do not wait for quota to replenish. Dispatch and cancellation release each queue slot once.

## File-by-File Plan

Implement rolling checks in `internal/waf/bot_limits.go`, with tests in `bot_limits_test.go`. Queue ordering lives in `ip_wait_queue.go` and its tests. The HTTP response is covered in `tests/http_test.go`.
