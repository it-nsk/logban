# IPv6 Pass-Through

Status: Implemented locally

## Goal

After validating request metadata, allow native IPv6 clients to PASS through the WAF to the existing `X-Accel-Redirect` flow. IPv6 requests do not enter IPv4 state, waiting, quota, or nftables handling. Keep IPv4-mapped IPv6 addresses normalized with `Unmap` so they continue through the IPv4 path. Include valid IPv6 addresses in in-memory top statistics.

## Edge Cases

- Malformed or missing client-IP metadata, or an invalid path, returns HTTP 400.
- Native IPv6 must bypass IPv4-only policy without being misclassified as invalid metadata.
- IPv4-mapped IPv6 addresses are unmapped and handled by existing IPv4 policy.
- Statistics include valid native IPv6 requests without creating IPv4 table entries or bans.
- PASS preserves the established response and internal redirect behavior.

## Data/API Contracts

- Client-IP metadata is parsed as an IP address; invalid input returns 400.
- Native IPv6: PASS and `X-Accel-Redirect`; no IPv4 table, wait, quota, or nftables action.
- IPv4-mapped IPv6: apply `netip.Addr.Unmap()` and use the IPv4 path.
- Top statistics may contain normalized IPv4 and native IPv6 address strings.

## File-by-File Plan

- `internal/waf/http.go`: validate metadata and branch native IPv6 to PASS while retaining IPv4-mapped normalization.
- `internal/waf/request_stats.go`: include valid native IPv6 addresses in top statistics without adding them to the IPv4 state table.
- `tests/http_test.go`: cover native IPv6 PASS, IPv4-mapped handling, invalid metadata 400, and statistics.
- `docs/specs/http.md`: update the existing contract that currently rejects native IPv6.
- `README.md`: document how the WAF handles native IPv6.
