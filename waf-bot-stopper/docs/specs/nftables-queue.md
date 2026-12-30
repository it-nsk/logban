# nftables action queue

Status: Implemented locally

## Goal

Raise the pending nftables action limit from 256 to 1,000,000 and expose it as a startup setting. Keep the worker asynchronous and preserve RAM bans independently of nftables.

## Edge Cases

- The queue is allocated only when nftables is enabled. A buffered channel with one million 48-byte entries reserves about 46 MiB of heap on amd64.
- A saturated queue logs the dropped action. Its RAM ban remains active.
- Expired actions are skipped. A larger queue does not increase the throughput of the single worker.

## Data/API Contracts

- Optional JSON field `nft_queue_size` defaults to 1,000,000. Accept integer values from 1 through 1,000,000.
- The field controls pending process actions. Kernel set capacity remains a property of the nftables configuration.

## File-by-File Plan

- `cmd/waf/config.go`, `config.example.json`: define, validate, and illustrate queue capacity.
- `cmd/waf/main.go`, `cmd/waf/nftables.go`: pass the configured capacity to the nftables worker.
- `cmd/waf/nftables_test.go`, `tests/startup_test.go`: verify bounded overflow with a fake worker and reject invalid capacities.
- `README.md`: document the queue and kernel set distinction.
