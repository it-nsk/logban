# WAF service

Status: first rollout implemented locally. Live rollout and deferred checks pending.

## Goal

Run one Go WAF process for all Nginx workers, with bounded IPv4 state, RAM statistics, and optional nftables enforcement. Use an isolated stand before live rollout.

## Functional specifications

| Specification | Scope |
| --- | --- |
| [First rollout](bgtweb-first-rollout.md) | DDoS, allowlist, RAM statistics, and Nginx handoff |
| [IP state](ip-state.md) | Initial delay, capacity, idle expiry, root burst, and ban wakeup |
| [Admission](admission.md) | Atomic quotas, queue priority, and RPS |
| [Request rules](request-rules.md) | User-Agent classes and query-string signatures |
| [Event storage](events.md) | SQLite schema, writes, and refusal statistics |
| [HTTP integration](http.md) | Trusted input, HTTP decisions, and Nginx to PHP-FPM handoff |
| [IPv6 pass-through](ipv6-pass-through.md) | IPv6 admission and RAM statistics |
| [Startup configuration](startup-config.md) | JSON configuration and flag precedence |
| [nftables action queue](nftables-queue.md) | Queue capacity and memory cost |
| [Operations](operations.md) | nftables, isolated verification, manual rollout and rollback |

## Edge Cases

An active ban takes precedence over a new admission. A new root burst takes precedence over a full waiting queue. A cancelled wait frees capacity and does not admit a request. RAM state starts empty after restart. An installed nftables element retains its kernel timeout.

## Data/API Contracts

The sequence is trusted IPv4 normalization, arrival accounting, allowlist, DDoS check, initial wait, and any enabled bot quota. Record each outcome in RAM. PASS returns an internal Nginx redirect. Keep waiting and nftables operations outside the IP state mutex.

## File-by-File Plan

- `go.mod`: Go module.
- `allowlist.txt`, `internal/waf/allowlist.go`: IPv4 allowlist configuration.
- `cmd/waf/main.go`: process startup, Unix socket, and configuration flags.
- `internal/waf/ip_state.go`, `ip_state_test.go`: individual IP state, root history, and bans.
- `internal/waf/ip_table.go`, `ip_table_test.go`: bounded shared IPv4 table and idle cleanup.
- `internal/waf/ip_wait_queue.go`, `ip_wait_queue_test.go`: initial delay, queue limits, priority, and cancellation.
- `internal/waf/bot_limits.go`, `bot_limits_test.go`: optional bot quotas.
- `internal/waf/user_agent.go`, `tests/user_agent_test.go`: User-Agent classification.
- `internal/waf/request_stats.go`, `cmd/waf/stat.go`, `tests/stat_test.go`: RAM statistics and command output.
- `internal/waf/http.go`, `tests/http_test.go`, `tests/nginx_test.go`: HTTP contract and isolated Nginx handoff.
- `tests/startup_test.go`: compiled command and Unix socket lifecycle.
- `cmd/waf/nftables.go`, `nftables_test.go`: timeout elements and fake command verification.
- `README.md`: manual installation, setup, operation, and rollback.

SQLite, query scanning, and challenge responses remain separately specified work.
