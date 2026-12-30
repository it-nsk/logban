# WAF: сборка, установка и запуск

Полный пример настроек находится в [`config.example.json`](config.example.json).

## 1. Сборка

Собирать из корня проекта. Пример для Linux-сервера с процессором x86-64:

```sh
GOOS=linux GOARCH=amd64 CGO_ENABLED=0 go build -buildvcs=false -o waf ./cmd/waf
```

Для ARM64 замените `GOARCH=amd64` на `GOARCH=arm64`. Архитектуру сервера можно проверить командой `uname -m` (`x86_64` — amd64, `aarch64` — arm64). Для сборки используйте Go 1.26.

## 2. Установить бинарник и конфигурацию

Подготовьте конфиг из примера и укажите в нём пути, действующие на сервере:

```sh
cp config.example.json config.json
```

Например, задайте `"socket": "/run/waf/waf.sock"` и `"allowlist": "/etc/waf/allowlist.txt"`. Создайте `allowlist.txt` с нужными IPv4/CIDR. Передайте три файла на сервер:

```sh
scp ./waf ./config.json ./allowlist.txt user@server:/tmp/
```

Установите бинарник, конфиг и список разрешённых адресов в системные каталоги:

```sh
sudo install -o root -g root -m 0755 /tmp/waf /usr/local/bin/waf
sudo install -d -o root -g www-data -m 0750 /etc/waf
sudo install -o root -g www-data -m 0640 config.json /etc/waf/config.json
sudo install -o root -g www-data -m 0640 allowlist.txt /etc/waf/allowlist.txt
```

Замените `www-data` на группу, к которой принадлежит Nginx, если на сервере она называется иначе. В конфиге укажите абсолютный путь к allowlist: `/etc/waf/allowlist.txt`. В allowlist указывайте по одному IPv4 или IPv4 CIDR на строку.

## 3. Настроить лимиты ботов

Лимиты из JSON задаются количеством запросов на каждое окно. Чтобы включить их, установите `"bot_limits": true`:

```json
"bot": {
  "bot_limits": true,
  "bot_retry_after": 60,
  "bot_rps_windows": [1, 3, 10],
  "bot_rps_limits": {
    "BOT": [2, 8, 30],
    "BAI": [5, 20, 75],
    "BSE": [15, 60, 225]
  }
}
```

| Группа | 1 секунда | 3 секунды | 10 секунд |
|---|---:|---:|---:|
| BRO — браузеры | без лимита | без лимита | без лимита |
| BSE — поисковые боты | 15 | 60 | 225 |
| BAI — ИИ-боты | 5 | 20 | 75 |
| BOT — прочие боты | 2 | 8 | 30 |

Значения в каждой строке соответствуют окнам из `bot_rps_windows` в том же порядке. При выключенном `bot_limits` квоты не применяются. `bot_retry_after` задаёт значение `Retry-After` для отказа 429.

В объекте `ddos` настраиваются ожидание нового IP, длительность бана, порог запросов, окно и защищаемый путь. В объекте `sys` задаётся максимальное число IP в RAM. Для блокировок через nftables задайте `nft_table` и `nft_set`; набор должен быть заранее создан в указанной таблице `inet`, а правило firewall должно отбрасывать адреса из этого набора. Пустой `nft_set` оставляет блокировки только в RAM. При использовании nftables службе нужна возможность `CAP_NET_ADMIN`.

## 4. Проверить и запустить WAF

Сначала проверьте JSON и allowlist. Проверка не запускает сервер:

```sh
sudo /usr/local/bin/waf -t /etc/waf/config.json
```

Запуск в терминале вручную:

<details>
<summary>Простой запуск без настройки systemd</summary>

```sh
sudo install -d -o www-data -g www-data -m 0750 /run/waf
sudo -u www-data /usr/local/bin/waf -config /etc/waf/config.json
```

Остановка — `Ctrl+C`. После выхода из терминала или перезагрузки сервера WAF остановится.

</details>

Для постоянного запуска при старте сервера используйте systemd:

<details>
<summary>Настройка systemd</summary>

WAF слушает Unix-сокет из поля `socket` конфига. Создайте `/etc/systemd/system/waf.service`:

```ini
[Unit]
Description=WAF request filter
After=network.target

[Service]
User=www-data
Group=www-data
RuntimeDirectory=waf
RuntimeDirectoryMode=0750
UMask=0007
ExecStart=/usr/local/bin/waf -config /etc/waf/config.json
Restart=on-failure
# Нужны только если nft_set задан в конфиге:
# AmbientCapabilities=CAP_NET_ADMIN
# CapabilityBoundingSet=CAP_NET_ADMIN

[Install]
WantedBy=multi-user.target
```

Если у Nginx другая группа, укажите её вместо `www-data` и проверьте доступ Nginx к `/run/waf/waf.sock`. Если задействованы nftables-блокировки, раскомментируйте обе строки с `CAP_NET_ADMIN`. Запустите службу:

```sh
sudo systemctl daemon-reload
sudo systemctl enable --now waf
sudo systemctl status waf --no-pager
```

При старте systemd создаёт `/run/waf`; права на каталог и сокет должны позволять Nginx подключаться.

</details>

## 5. Подключить главную страницу в Nginx

Добавьте locations внутрь нужного `server {}`. Пример защищает только `/`; остальные адреса сайта он не меняет. Замените путь к PHP-FPM и, если нужно, путь к `index.php`:

```nginx
location = / {
    set $waf_endpoint /check;
    proxy_pass http://unix:/run/waf/waf.sock:$waf_endpoint$is_args$args;
    proxy_set_header X-WAF-Client-IP $remote_addr;
    proxy_set_header X-WAF-Path $uri;
    proxy_read_timeout 10s;
    proxy_intercept_errors off;
}

location @waf_php {
    include fastcgi_params;
    fastcgi_param SCRIPT_FILENAME $realpath_root/index.php;
    fastcgi_param DOCUMENT_ROOT $realpath_root;
    fastcgi_param SCRIPT_NAME /index.php;
    fastcgi_pass unix:/run/php/php-fpm.sock;
}
```

После PASS WAF отвечает заголовком `X-Accel-Redirect: @waf_php`, и Nginx передаёт запрос в PHP-FPM. `@waf_php` — именованный внутренний location: снаружи обратиться к нему нельзя, отдельная директива `internal;` для него не нужна. `proxy_read_timeout` должен быть больше `ddos_observation_time`.

Проверьте конфигурацию и примените её:

```sh
sudo nginx -t
sudo systemctl reload nginx
```

## 6. Проверить запущенный WAF и посмотреть статистику

Эта команда читает настройки у работающего процесса через его сокет, включая переопределения при запуске:

```sh
sudo /usr/local/bin/waf --info -socket /run/waf/waf.sock
```

`waf -t /etc/waf/config.json` проверяет файл на диске; `waf --info ...` показывает конфиг, загруженный работающим WAF.

Статистика за интервал времени:

```sh
sudo /usr/local/bin/waf stat -socket /run/waf/waf.sock \
  -from '2026-12-30T09:00:00+07:00' -to '2026-12-30T10:00:00+07:00'
```

Время задаётся в RFC3339. Статистика хранится в RAM процесса и после его перезапуска начинается заново.

## Откат

Верните прежний Nginx location, выполните `sudo nginx -t` и `sudo systemctl reload nginx`. Затем остановите WAF-службу. Если до включения WAF менялось firewall-правило, отдельно восстановите прежнее правило и конфигурацию nftables.
