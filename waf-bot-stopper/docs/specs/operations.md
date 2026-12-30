# nftables and manual operation

Status: local nftables command verified with a fake executable. Live firewall activation pending.

## Goal

Enforce new DDoS bans in nftables when configured and document a manual rollout and rollback.

## Data/API Contracts

With `-nft-set NAME`, enqueue an IPv4 element for a new ban in an existing timeout set in the configured `inet` table. The `nft_table` field defaults to `waf`. Use the remaining ban lifetime as element timeout. A bounded worker runs the action outside the RAM mutex, with a one-second command timeout independent of the client connection. Isolated tests substitute a fake executable.

## Edge Cases

A firewall failure or full action queue leaves the RAM ban effective and is reported in process logs. A packet dropped at the firewall does not reach the WAF and produces no request statistics entry. Limit rules to intended HTTP ports. A host-level set can affect multiple sites on the same listener. For deployments behind another proxy, check that the IP visible to nftables is the intended client IP before enabling enforcement.

## File-by-File Plan

Use `cmd/waf/nftables.go` and `nftables_test.go` for the action and its test substitute. In `README.md` include build and launch, socket ownership, Nginx PHP-FPM example, `nginx -t`, dedicated nftables set parameters, activation order, and rollback.
