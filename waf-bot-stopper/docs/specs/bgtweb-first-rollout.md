# First WAF rollout for bgtweb

Status: implemented locally. Live bgtweb rollout pending.

## Goal

Protect PHP-FPM from bursts on the home page and inspect WAF decisions from the command line. Verify the flow locally before changing bgtweb.

## Data/API Contracts

1. Nginx sends the request to `/check` over the WAF Unix socket. It overwrites `X-WAF-Client-IP` with the trusted IPv4 address and `X-WAF-Path` with the normalized path. The WAF records the arrival in RAM.
2. Requests from the IPv4 allowlist go straight to PASS. Load `-allowlist FILE` at startup. The file accepts one IPv4 address or prefix per line, blank lines, and comments starting with `#`. Fail startup on invalid input when the option is supplied.
3. Check the existing ban and count each unblocked request to `/` once. The 21st request within a rolling 10 seconds starts a one-hour RAM ban. Return 503 and wake all pending requests for that IP with the ban decision immediately. Keep the existing table and waiter capacity limits.
4. On the first request from any unknown, non-allowlisted IP, start a shared one-second wait. At the deadline, release the eligible requests to PASS. A request can end early on a ban or client cancellation. An active ban applies to all paths.
5. PASS returns `X-Accel-Redirect: @waf_php`. The named internal Nginx location hands the original request to PHP-FPM. The WAF records its own decision, which precedes the final PHP response. DDoS and capacity refusals return 503 with distinct rules. Invalid metadata returns 400.

Read RAM statistics with `./logban stat -socket PATH -from TIME -to TIME`. Build the existing Go command with the local output name `logban` to use that invocation. The subcommand queries `/stat` over the Unix socket. The interval is based on request arrival, includes `from`, and excludes `to`; times use RFC 3339. Reserve an entry at arrival and fill its outcome after the WAF decides. Retain the latest 100,000 arrivals and report partial intervals when older data was overwritten or predates the process. Report totals by WAF outcome, pending and cancelled counts, new bans in the interval, active bans at query time, and top 20 IPv4 addresses by total, PASS, and refusals.

Treat a new ban as an action separate from the HTTP decision. The default uses the RAM action. The optional nftables action executes once per new ban outside the state mutex. SQLite, challenge responses, and scan checks are deferred. Bot quotas are opt-in.

## Edge Cases

- The allowlist bypasses waiting and DDoS checks and contributes to PASS statistics.
- A new ban takes effect while requests wait. Client cancellation releases the queue slot and is counted without an HTTP outcome.
- A root burst is counted before checking queue capacity. A capacity refusal never starts a ban.
- Verify that the internal route preserves the method, query, and POST body. Verify that callers cannot reach the diagnostic route or replace trusted metadata through public Nginx requests.
- The optional bot-quota phase keeps browsers free of rate caps, groups bot attempts separately, and counts short-window refusals in longer windows. Scan thresholds can be designed when scan checks are scheduled.

## File-by-File Plan

1. Request path and allowlist. Add `allowlist.txt`, `internal/waf/allowlist.go`, `internal/waf/http.go`, and `tests/http_test.go`. Change `cmd/waf/main.go`, `internal/waf/ip_table.go`, `internal/waf/ip_wait_queue.go`, and `internal/waf/ip_wait_queue_test.go` to wire the handler and the one-second hold without rate caps.
2. Statistics. Add `internal/waf/request_stats.go`, `cmd/waf/stat.go`, and `tests/stat_test.go`. Wire the local route in `internal/waf/http.go` and the subcommand in `cmd/waf/main.go`.
3. Isolated Nginx handoff and rollout instructions. Add `tests/nginx_test.go` and update `README.md` with socket configuration, startup, validation, and rollback. Changes to live bgtweb remain a separate approval.

The optional firewall action is documented in [operations.md](operations.md). Bot quotas are documented in [admission.md](admission.md).
