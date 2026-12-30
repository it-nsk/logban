# Tunable WAF policy

Status: system capacity, DDoS settings, and configuration check implemented locally. Bot settings implemented locally. Scan settings pending.

## Goal

Expose operational WAF policy in grouped JSON and report the effective values through the running process's info command.

## Data/API Contracts

The `sys`, `ddos`, and `bot` objects group policy fields in startup JSON and runtime info. The legacy top-level `bot_limits` takes precedence over `bot.bot_limits` if supplied.

- `sys_max_ips`: 3000000 in the example. Allocate IP state as clients arrive.
- `ddos_observation_time`, `ddos_ban_duration`, and `ddos_window`: seconds, set to 5, 3600, and 10 in the example.
- `ddos_threshold` and `ddos_path`: ban on the 21st matching request, with the path expression `^/$` in the example.
- `waf -t PATH` checks JSON, runtime arguments derived from it, and any configured IPv4 allowlist without binding a socket or starting the nftables worker.
- Existing configurations that omit the new fields retain their existing defaults.
- `bot_retry_after` is the Retry-After value in seconds. `bot_rps_windows` contains durations in seconds. `bot_rps_limits` contains maximum request counts in that order. The example sets 1/3/10-second windows, BOT 2/8/30, BAI 5/20/75, and BSE 15/60/225. BRO has no quota.
- `bot_ua_patterns` assigns request User-Agents in BSE, BAI, BOT, BRO order. The example BRO pattern is the catch-all. A request matching none of the configured patterns is classified as BOT.
- `scan_threshold`, `scan_window`, and `scan_patterns` remain pending.

## Edge Cases

Reject invalid sizes, durations, and path expressions at startup. Match the trusted path without query arguments. An active ban applies to every path. Decide bans before waiting and use the selected ban duration for both statistics and nftables. Nginx's proxy read timeout must exceed the configured observation time.

## File-by-File Plan

- `cmd/waf/config.go`, `cmd/waf/main.go`: decode and validate the sections, then initialize the HTTP handler.
- `internal/waf/http.go`, `ip_table.go`, `ip_state.go`, `ip_wait_queue.go`, and `request_stats.go`: apply runtime capacity, path, threshold and timing settings.
- Existing state, HTTP, startup, and Nginx tests: cover the default and custom settings.
- `config.example.json` and `README.md`: document the active fields and timeout relationship.
- `internal/waf/bot_limits.go`, `user_agent.go`, and their tests: compile configured bot rules and apply group limits.
