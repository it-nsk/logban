# WAF

## Local startup

Build using Go 1.26 and start the command on a temporary Unix socket:

```sh
waf_run=$(mktemp -d)
go build -buildvcs=false -o "$waf_run/logban" ./cmd/waf
printf '%s\n' "$waf_run/waf.sock"
"$waf_run/logban" -socket "$waf_run/waf.sock" -allowlist ./allowlist.txt
```

`-socket PATH` is required. Its parent directory must already exist, and the WAF process needs permission to write there. For Nginx access, use a dedicated directory owned by the WAF account with group access for Nginx, and start the WAF with a restrictive umask that allows the shared group to connect, such as `0007`. The WAF reads `allowlist.txt` at startup. Put one IPv4 address or prefix per line. Restart to apply changes.

To check the listener from a second terminal, substitute the printed socket path:

```sh
curl -i --unix-socket /path/to/waf.sock \
  -H 'X-WAF-Client-IP: 192.0.2.7' -H 'X-WAF-Path: /' http://localhost/check
```

The first request from a non-allowlisted IP waits up to one second. A burst of 21 requests to `/` within ten seconds starts a one-hour RAM ban and returns 503 to pending requests. PASS returns `X-Accel-Redirect: @waf_php`.

Stop the foreground process with Ctrl+C, or send SIGTERM to its PID. On normal shutdown the process releases its socket path so the next start can reuse it.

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
    proxy_read_timeout 5s;
}

location @waf_php {
    include fastcgi_params;
    fastcgi_param SCRIPT_FILENAME /path/to/app/index.php;
    fastcgi_pass unix:/run/php/php-fpm.sock;
}
```

Start the WAF, validate the Nginx configuration with `nginx -t`, and verify GET, POST, and the original query through the protected route. For rollback, restore the previous application location, validate it with `nginx -t`, and reload Nginx before stopping the WAF.

## Optional enforcement

Enable bot rate caps with `-bot-limits`. The windows are one, three, and ten seconds. BOT caps are 2, 8, and 30 requests. BAI caps are 5, 20, and 75. BSE caps are 15, 60, and 225. Each group is counted separately across the process. Attempts that receive 429 still count in longer windows. Browsers have no rate cap.

Use `-nft-set blocked_v4` to send new bans to a preconfigured IPv4 timeout set named `blocked_v4` in the `inet waf` table. The process must have permission to add elements. Scope the set's consuming rules to the intended HTTP listeners. The default uses RAM bans only.

## Tests

Run all tests with `go test -buildvcs=false -count=1 ./...`. Black-box tests live in `tests/`. The startup test builds the command as a subprocess, so use `-count=1` to rerun it after command changes. Tests that inspect private WAF state live alongside the package in `internal/waf/`.
