# Конфигурация и режимы защиты

The installed file is `/etc/logban/config.json`; the template is [`deploy/config.example.json`](../deploy/config.example.json). A one-log configuration uses `log_file`. For several logs, use `log_sources` instead; do not combine the two forms.

Example with two access logs, two parsers, per-rule URL patterns, and rule-level whitelists:

```json
{
  "log_sources": {
    "main_site": {
      "path": "/var/log/nginx/site_access.log",
      "format": "nginx_custom",
      "log_format": "log_format logban '$remote_addr - $remote_user [$time_local] \"$request\" $status $body_bytes_sent \"$http_referer\" \"$http_user_agent\"';"
    },
    "admin_site": "/var/log/nginx/admin_access.log"
  },
  "database_path": "/var/lib/logban/logban.sqlite",
  "start_position": "end",
  "block_mode": "dry_run",
  "block_duration": "1m",
  "block_tcp_ports": [80, 443],
  "engine": {
    "ignore_ips": [],
    "rules": [
      {
        "id": "web-homepage",
        "log_source": "main_site",
        "path_regex": "^/$",
        "window": "5s",
        "threshold": 5,
        "group_by": "ip",
        "ignore_ips": ["192.0.2.10"]
      },
      {
        "id": "inside-login",
        "log_source": "admin_site",
        "path_regex": "^/login$",
        "window": "10s",
        "threshold": 5,
        "group_by": "ip",
        "ignore_ips": ["198.51.100.7"]
      }
    ]
  }
}
```

`192.0.2.10` and `198.51.100.7` are documentation-only addresses. Replace them with trusted client IPs visible in the Nginx log, or remove them. The global `engine.ignore_ips` applies to all rules; a rule's `ignore_ips` applies only to that rule. Whitelisted requests remain in traffic statistics but do not enter that rule's detection window.

The paths and URL patterns above are examples. Confirm the log paths and `log_format` in your Nginx config, and set each `path_regex` to a path that the corresponding site actually serves. The parser checks the URL path without query parameters. Multiple rules can use one source; each input line is read and parsed once, then evaluated against that source's rules.

<details>
<summary>Config fields and behavior</summary>

| Field | Meaning |
| --- | --- |
| `log_file` | One Nginx access log; uses `nginx_combined`. |
| `log_sources` | Named log files. A value can be a path string or an object with `path`, `format`, and, for custom logs, `log_format`. |
| `log_source` | Source name a rule evaluates. Required when `log_sources` has multiple entries. |
| `path_regex` | Regular expression matched against the URL path, without query parameters. |
| `window`, `threshold` | Detection occurs on every matching request when the count in the sliding window reaches the threshold. |
| `group_by` | One field: `ip`, `user_agent`, `method`, `path`, or `status`. Only `ip` rules can block. |
| `ignore_ips` | IPv4/IPv6 addresses or CIDR networks. Supports a global list and per-rule lists. |
| `start_position` | `end` processes new lines; `beginning` reads the existing log from the start. |

`nginx_custom` requires `$remote_addr`, a timestamp (`$time_local`, `$time_iso8601`, or `$msec`), `$status`, and either `$request` or `$request_method` with `$uri`/`$request_uri`. The directive is compiled once at startup. The service account must be able to read every configured log. `monitor` shows all source names and paths.

After switching to `log_sources`, remove any active `LOGBAN_LOG_FILE` override from `/etc/default/logban`. Restart the daemon after config changes.

</details>

## Observe or block

`dry_run` is the default for rules without an explicit action: detections are recorded and logged, but the firewall is unchanged. Explicit actions can enable enforcement even when the global mode is `dry_run`. To enable real blocking, install `nftables` and set `block_mode` to `nftables`, or install `iptables`/`ipset` and set it to `iptables` (the CentOS 7-compatible backend), then restart `logban`. `block_duration` accepts whole minutes from `1m` to `60m`. Repeated detections do not extend an active block.

`hybrid` gives every rule an independent `action`: `dry_run`, `soft_block`, `nftables`, `iptables`, or `custom`. A site can therefore use two enforcement levels, another log source can be observation-only, and a third can use only firewall blocking in the same daemon. Every hybrid rule must set `action`; hybrid does not require all action types to be present. `soft_block`, `nftables`, and `iptables` require `group_by: "ip"`, while `dry_run` remains analytical and may use the other supported groupings. If soft and firewall rules both match, the firewall block takes practical precedence until it expires; their leases remain independent.

Firewall rules may override the global duration with `block_duration`, including a Go duration such as `90s`, `15m`, or `2h30m`. A rule can also enable progressive blocking with `repeat_block_multiplier` from 2 through 16 and `repeat_block_max_duration`. For example, a base duration of `2m`, multiplier `2`, and maximum `30m` gives `2m → 4m → 8m → 16m → 30m`; the series is reset after seven days without a block. A detection while the same IP is still actively blocked does not increase the series. `iptables`+`ipset` accepts at most `2147483s` (596ч 31м 23с); for a longer or permanent block select `nftables`. The `custom` action starts an absolute binary without a shell; only `{ip}` and `{duration}` placeholders are allowed and execution is limited to 15 seconds.

In `dry_run`, an explicit rule `action` takes precedence: a rule with `action: "nftables"`, `"iptables"`, or `"soft_block"` still enforces that action. To observe every rule, set each rule action to `dry_run`. The global `soft_block`, `nftables`, and `iptables` modes override stored rule actions without deleting them. Returning to `hybrid` restores the per-rule choices.

`block_tcp_ports` limits blocking to TCP destination ports, for example `[80, 443]`. If omitted or empty, the address is blocked on all protocols and ports. For Docker traffic, the `forward` rule sees the container-side port after destination NAT. Blocking is server-wide, not limited to one Nginx site. Behind a proxy, make sure Nginx records the real client IP before enabling enforcement.

The systemd unit grants `CAP_NET_ADMIN` (Linux permission to manage host networking) to the launcher. `iptables` additionally needs `CAP_NET_RAW` because its ipset matcher resolves a set through a raw IPv4 socket. `launch` retains only the capabilities required by the effective backend and drops both for observe/soft-block mode. On systemd before v229 (including stock CentOS 7), the installer selects a hardened legacy unit running as root because those releases cannot pass ambient capabilities to the unprivileged daemon; it keeps group `logban` so the web-control socket remains available to the local web service. For compatibility with existing installations, LogBan keeps the `inet antiddos` table and does not flush other nftables tables; the iptables backend uses only its named ipsets and tagged rules. A firewall action selected by one site's log blocks the client IP on the configured server ports, not only on that virtual host.

<details>
<summary>Monitor, unblock, and service commands</summary>

```shell
# Live monitor; defaults to 20 rows per section
sudo -u logban /usr/local/bin/logban monitor

# Show up to 100 rows per section; refresh remains every two seconds
sudo -u logban /usr/local/bin/logban monitor --limit 100

# One snapshot
sudo -u logban /usr/local/bin/logban monitor --once --limit 5

# Remove one active firewall block
sudo -u logban /usr/local/bin/logban unblock 203.0.113.10

# Control the background service
sudo systemctl stop logban
sudo systemctl start logban
sudo systemctl restart logban
```

`unblock` accepts one IPv4 or IPv6 address. The CLI asks the running daemon over `/run/logban/control.sock` to change the configured firewall backend; the CLI itself has no firewall capability.

</details>


[Содержание руководства](README.md)

## Системный журнал

Источник `journald` получает поток новых записей всех служб без отдельных
сокетов LogBan. Для старых конфигураций принимается имя `journald_sshd`.
На этапе автообнаружения установщик выбирает этот источник для активного SSH.
Добавить его вручную можно через панель. При непрерывном чтении после перезапуска
обработка продолжается с момента подключения. Исторический импорт не поддерживается.

[Стандартный шаблон SSH](../internal/parser/presets/ssh.json) действует по умолчанию.
В файле конфигурации можно дополнить его парсерами других служб. Пример фрагмента
с одним дополнительным парсером и правилом наблюдения для него приведён ниже.
При редактировании сохраните нужные существующие правила в `engine.rules`.

```json
{
  "log_sources": {
    "system-journal": {
      "format": "journald",
      "journal_parsers": [{
        "units": ["example.service"],
        "uid": "1001",
        "method": "APP",
        "status": 401,
        "events": [{
          "pattern": "^Denied (?P<ip>[0-9a-fA-F:.]+)$",
          "path": "/app/denied"
        }]
      }]
    }
  },
  "engine": {
    "rules": [{
      "id": "app-denied", "log_source": "system-journal",
      "type": "rate", "enabled": true, "action": "dry_run",
      "path_regex": "^/app/denied$", "group_by": "ip",
      "window": "60s", "threshold": 5
    }]
  }
}
```

Замените имя службы и UID на значения своего приложения. Отбор использует
`_SYSTEMD_UNIT`, при наличии `uid` и `commands` также `_UID` и `_COMM`.
Шаблоны применяются к однострочному `MESSAGE` в порядке объявления до первого
совпадения. Нужна именованная группа `ip`. Значения `method`, `status` (100–599)
и `path` передаются движку правил. Нераспознанные записи пропускаются.
Текст совпавшего сообщения может сохраняться в инцидентах. Не подключайте
сообщения с секретами. Настройка дополнительных парсеров пока доступна в JSON.
