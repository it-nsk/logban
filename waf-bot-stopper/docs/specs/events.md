# SQLite refusal events

Status: specified. Implementation pending.

The [first rollout](bgtweb-first-rollout.md) uses in-memory arrival and outcome statistics, including PASS. This SQLite contract is deferred.

## Goal

Count WAF refusals by reason and count newly started bans separately.

## Data/API Contracts

Use the approved `github.com/mattn/go-sqlite3` driver. The single table is `waf_events`:

| Column | Type |
| --- | --- |
| id | INTEGER PRIMARY KEY |
| ip | TEXT NOT NULL |
| at_ms | INTEGER NOT NULL |
| ua_group | TEXT NOT NULL |
| decision | TEXT NOT NULL |
| rule | TEXT NOT NULL |
| ban_started | INTEGER NOT NULL DEFAULT 0 |

Store the normalized client IP, decision time in Unix milliseconds, request UA group, decimal HTTP decision, and stable rule identifier. Insert one row per WAF refusal, with 1 only for the request that starts a ban. Statistics filter `at_ms` over a half-open interval and group by `rule`; sum `ban_started` for new bans.

## Edge Cases

PASS updates memory only. Wait cancellations have no refusal event. Later requests blocked in RAM have the ban's rule with `ban_started=0`. Use a database operation deadline outside the RAM mutex. Surface write failures in process logs and preserve the original refusal decision.

## File-by-File Plan

Implement in `internal/waf/events.go` and test using a temporary SQLite database in `events_test.go`. Document statistics queries in `README.md`.
