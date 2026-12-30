# Request rules

Status: User-Agent classification is connected to optional HTTP bot quotas. Query signatures are deferred.

## Goal

Classify every request by User-Agent and reject explicit scan signatures in query parameters.

## Data/API Contracts

`UserAgentClassify(ua)` uses case-insensitive regular expressions with token boundaries. Match BSE for Googlebot, bingbot, YandexBot, and DuckDuckBot. Match BAI for GPTBot, OAI-SearchBot, ChatGPT-User, ClaudeBot, Claude-SearchBot, and Claude-User. Match BOT for other bot, crawler, or spider markers, curl, wget, python-requests, and empty UA. Use BRO otherwise. Specific crawler tokens take precedence over generic markers.

A later scan phase will inspect query parameters after one URL decoding pass. Use explicit signatures and evaluate a threshold of three matches per IP in a rolling window before refusing. Choose the exact window and response during that phase.

## Edge Cases

The UA group is evaluated per request, including requests sharing one IP, and does not establish crawler identity. Keep provider verification in the README. A malformed query component must not suppress inspection of other components. Verify match and non-match behavior with isolated, non-executing fixtures.

## File-by-File Plan

Use `internal/waf/user_agent.go` and `tests/user_agent_test.go` for classification. Use `internal/waf/query_scan.go` and `query_scan_test.go` for query signatures. Include request-level 403 coverage when the HTTP path is wired.
