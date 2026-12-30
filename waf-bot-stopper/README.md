# WAF

## Local startup

Build using Go 1.26 and start the command on a temporary Unix socket:

```sh
waf_run=$(mktemp -d)
go build -buildvcs=false -o "$waf_run/logban" ./cmd/waf
printf '%s\n' "$waf_run/waf.sock"
"$waf_run/logban" -socket "$waf_run/waf.sock" -allowlist ./allowlist.txt
```

A socket path is required. Its parent directory must already exist, and the WAF process needs permission to write there. For Nginx access, use a dedicated directory owned by the WAF account with group access for Nginx, and start the WAF with a restrictive umask that allows the shared group to connect, such as `0007`. The WAF reads `allowlist.txt` at startup. Put one IPv4 address or prefix per line. Restart to apply changes.

For regular startup, copy the example and edit the values for your installation:

```sh
cp config.example.json config.json
./logban -t config.json
./logban -config config.json
```

Use `waf -t PATH` to validate the JSON and its IPv4 allowlist without starting the listener. The allowlist is a text file with one IPv4 address or CIDR per line.

The `sys.sys_max_ips` field caps the IP table. Fields in the `ddos` object control the observation time, ban duration, request threshold, rolling window, and protected path regex. All three time values are in seconds. The example uses up to 3,000,000 IPs and a five-second observation. Omitted fields keep the previous defaults. Relative paths are resolved from the working directory. Explicit flags override config values. `config.json` is ignored by Git.

To check the listener from a second terminal, substitute the printed socket path:

```sh
curl -i --unix-socket /path/to/waf.sock \
  -H 'X-WAF-Client-IP: 192.0.2.7' -H 'X-WAF-Path: /' http://localhost/check
```

The first request from a non-allowlisted IPv4 address waits up to the configured observation time. A burst of 21 requests to `/` within ten seconds starts a one-hour RAM ban and returns 503 to pending requests. Native IPv6 passes after metadata validation and appears in statistics. PASS returns `X-Accel-Redirect: @waf_php`.

Stop the foreground process with Ctrl+C, or send SIGTERM to its PID. On normal shutdown the process releases its socket path so the next start can reuse it.

## Running configuration

```sh
waf --info -socket /run/waf/waf.sock
```

The command prints the running process's startup configuration as JSON, including flag overrides. Keep the Unix socket restricted and configure Nginx to proxy requests to `/check`.

## Statistics

```sh
"$waf_run/logban" stat -socket "$waf_run/waf.sock" \
  -from '2026-12-30T09:00:00+07:00' -to '2026-12-30T09:15:00+07:00'
```

The report uses the arrival interval `[from, to)` and the most recent 100,000 requests retained by the running process. It reports WAF outcomes, including PASS, rather than the eventual status from PHP. Pending and cancelled requests have separate counts.

## Nginx handoff

Use the WAF for the dynamic application location. Adapt the paths and keep the application's FastCGI settings in the named location.

```nginx
location / {
    set $waf_endpoint /check;
    proxy_pass http://unix:/run/waf/waf.sock:$waf_endpoint$is_args$args;
    proxy_set_header X-WAF-Client-IP $remote_addr;
    proxy_set_header X-WAF-Path $uri;
    proxy_read_timeout 10s;
}

location @waf_php {
    include fastcgi_params;
    fastcgi_param SCRIPT_FILENAME /path/to/app/index.php;
    fastcgi_pass unix:/run/php/php-fpm.sock;
}
```

Keep the Nginx proxy read timeout above the WAF observation time. Start the WAF, validate the Nginx configuration with `nginx -t`, and verify GET, POST, and the original query through the protected route. For rollback, restore the previous application location, validate it with `nginx -t`, and reload Nginx before stopping the WAF.

## Optional enforcement

Enable bot rate caps with `bot.bot_limits` or `-bot-limits`. The top-level `bot_limits` field is accepted for older configs and takes precedence over the nested value. The `bot_rps_windows` array lists rolling window lengths in seconds. Each `bot_rps_limits` array gives the request count allowed in the corresponding window. In the example the windows are 1, 3, and 10 seconds, with caps of 2/8/30 for BOT, 5/20/75 for BAI, and 15/60/225 for BSE. Groups share their quota across the process. Refused attempts count toward the longer windows. BRO has no quota.

The `bot_ua_patterns` regexes are checked in BSE, BAI, BOT, BRO order. The example uses BRO as the fallback. If a custom pattern set matches no group, use BOT. `bot_retry_after` sets the retry interval returned with 429 in seconds.

Set `"nft_set": "blocked_v4"` in the config, or pass `-nft-set blocked_v4`, to send new bans to a preconfigured IPv4 timeout set named `blocked_v4` in an existing `inet` table. Set `nft_table` to its name (default `waf`). Point the nftables drop rule to the same set and restart WAF after changing its configuration. The process must have permission to add elements. Scope the set's consuming rules to the intended HTTP listeners. An empty set name uses RAM bans only.

The nftables worker has a queue with a default capacity of 1,000,000 actions. Set `nft_queue_size` to an integer from 1 through 1,000,000 to reduce the capacity. The default queue reserves about 46 MiB of heap on amd64 when nftables is enabled. If it fills up, the WAF logs `nftables queue full` and the affected ban remains active in RAM. The kernel set has its own capacity.

## Tests

Run all tests with `go test -buildvcs=false -count=1 ./...`. Black-box tests live in `tests/`. The startup test builds the command as a subprocess, so use `-count=1` to rerun it after command changes. Tests that inspect private WAF state live alongside the package in `internal/waf/`.
