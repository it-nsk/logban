# HTTP and Nginx integration

Status: implemented locally. Live bgtweb rollout pending.

See the [first rollout](bgtweb-first-rollout.md) for the initial routes, trusted metadata, and outcomes.

## Goal

Share one trusted WAF service between Nginx workers and hand admitted requests back to Nginx for PHP-FPM.

## Data/API Contracts

Use a filesystem Unix socket restricted to the WAF and Nginx. Nginx replaces `X-WAF-Client-IP` with its trusted `$remote_addr` and `X-WAF-Path` with its normalized `$uri`. All proxied requests use `/check`. Convert IPv4 and IPv4-mapped addresses to four-byte IPv4 keys. Native IPv6 passes after metadata validation and appears in RAM statistics. Invalid metadata returns 400. The diagnostics endpoint is accessible over the local socket.

Start the command with `waf -socket PATH`. The parent directory must exist. On SIGINT or SIGTERM, stop accepting connections, remove the socket, and allow up to 10 seconds for active handlers to finish.

For PASS send `X-Accel-Redirect: @waf_php`. Configure a closed named location to run the original PHP request and preserve method, body, original URI, and query. For a refusal send the WAF status directly. Keep Nginx upstream timeouts above the fixed initial delay and configure disconnect propagation.

## Edge Cases

Verify an actual POST with query and body through Nginx: the named location must receive all three and must be inaccessible directly. Check that the fixed upstream route cannot expose diagnostics through public request URIs and that a public client header cannot override the trusted IP.

## File-by-File Plan

Use `cmd/waf/main.go` and `internal/waf/http.go`, with external tests in `tests/startup_test.go`, `tests/http_test.go`, and `tests/nginx_test.go`. Keep the manual configuration example in `README.md`.
