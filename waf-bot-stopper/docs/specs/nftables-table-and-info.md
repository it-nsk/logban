# Configurable nftables table and runtime info

Status: implemented.

## Goal

Make the nftables table name configurable and add a console command that prints the configuration held by the running WAF process.

## Edge Cases

- Validate the configured table and set names before starting the nftables worker.
- An empty set name keeps nftables enforcement disabled.
- The info command must query the running process over its Unix socket; reading the JSON file alone would not report in-memory state.
- The `/info` endpoint is available through the protected Unix socket. Nginx continues to proxy only `/check`.
- Preserve the current table name `waf` as the default so existing configurations retain behavior.

## Data/API Contracts

- Add `nft_table` to the startup JSON configuration. Its default is `waf`; nftables uses family `inet` and the configured table and set names.
- Start nftables with `nft add element inet <nft_table> <nft_set> ...`.
- `GET /info` returns the active startup configuration as JSON from process memory.
- `waf --info -socket PATH` requests `/info` over the supplied Unix socket and prints indented JSON to stdout.

## File-by-File Plan

- `cmd/waf/config.go`: load and validate `nft_table`, with the existing default `waf`.
- `cmd/waf/main.go`: pass the table name to nftables and dispatch the `--info` console command.
- `cmd/waf/nftables.go`: use the configured table name in the nft command.
- `cmd/waf/info.go`: query the running WAF over a Unix socket and print its active config.
- `cmd/waf/nftables_test.go`: cover validation and exact nft arguments for a configured table.
- `cmd/waf/main.go` and `info.go`: serve the active config from the private `/info` endpoint at the process boundary.
- `tests/info_test.go`: verify that `--info` reads the running process's in-memory config.
- `config.example.json`, `README.md`, `docs/specs/startup-config.md`, and `docs/specs/operations.md`: document the table setting and info command.
