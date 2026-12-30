# Startup Configuration

Status: Implemented locally

## Goal

Allow the WAF to load startup settings from standard-library JSON while retaining current startup flags. `-config PATH` is optional. Explicitly supplied flags override JSON values, including explicit `false` for boolean flags. Relative paths in JSON resolve from the process working directory.

## Edge Cases

- Missing or malformed JSON, unknown fields, and invalid settings fail startup with a clear error.
- An omitted JSON field retains the existing default or flag value.
- Explicit flag values override JSON even when the value is `false` or empty where supported.
- Relative socket and allowlist paths resolve from the working directory.
- Existing policy constants remain unchanged; `stat` behavior is unchanged.
- Example configuration is tracked; the local `/config.json` is ignored.

## Data/API Contracts

- Config format: standard-library JSON object with fields `socket`, `allowlist`, `bot_limits`, `nft_table`, `nft_set`, and `nft_queue_size`. The table defaults to `waf`. Use `waf --info -socket PATH` to read the effective startup configuration from the running process.
- CLI: optional `-config PATH`; all existing startup flags remain supported.
- Precedence: explicitly supplied CLI flags override JSON; unspecified flags use JSON values, then existing defaults.
- Relative path fields resolve relative to the process working directory.
- Unknown JSON fields and malformed JSON reject startup.

## File-by-File Plan

- `cmd/waf/main.go`: load optional JSON and merge it with explicitly supplied startup flags; preserve `stat` behavior and policy constants.
- `cmd/waf/config.go`: define the minimal JSON structure, strict decoding, path handling, and precedence logic.
- `tests/startup_test.go`: cover JSON loading, flag overrides including explicit `false`, malformed/unknown fields, and relative paths.
- `config.example.json`: provide a safe tracked example without machine-specific values.
- `.gitignore`: ignore `/config.json`.
- `README.md`: document config fields, precedence, path resolution, and startup usage.
