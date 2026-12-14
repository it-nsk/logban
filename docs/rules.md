# Настроить источник и правило в режиме наблюдения

## Результат

После этой процедуры LogBan читает выбранный журнал, проверяет строки новым
правилом и показывает события в панели. Действие **Наблюдение** (`dry_run`)
создаёт записи о срабатываниях, но не устанавливает firewall-блокировки.

## Перед началом

- Установлен LogBan из текущей ветки `dev` с веб-панелью; панель открыта через SSH-туннель.
- Есть абсолютный путь к журналу и права пользователя `logban` на чтение
  файла и проход по каталогам.
- Для Nginx custom access log известна полная директива `log_format`.

Поддерживаются Nginx combined/custom access, Nginx error, OpenSSH auth и
UFW/kernel netfilter. Для проверки Nginx-конфигурации найдите фактический
`access_log` и формат:

```sh
sudo nginx -T 2>/dev/null | grep -nE '^[[:space:]]*(server_name|log_format|access_log|error_log)'
```

## Вариант A: Web-панель

1. Откройте **Настройки → Источники логов → Добавить источник**.
2. Укажите имя источника, абсолютный путь и формат, затем нажмите **Сохранить**.
   Daemon проверит существование файла и доступ службы.
3. Перейдите в **Настройки → Правила → Добавить правило** или откройте правило
   для редактирования. Выберите источник, задайте условие пути или query,
   `window`, `threshold` и группировку. Начните с действия **Наблюдение**
   (`dry_run`). После проверки правила для реальных firewall-блокировок можно
   выбрать один из двух механизмов: **nftables** или **iptables** (с ipset).
   Для обоих нужен `group_by: ip`; для `iptables` на сервере также должны быть
   установлены `iptables`, `ip6tables` и `ipset`. Soft-block CAPTCHA — отдельное
   действие, это не firewall.
   Установщик с `--firewall auto` сохраняет рабочий стек iptables и ipset,
   если nftables отсутствует. Для установки nftables укажите `--firewall nftables`
   или установите пакет вручную:

   ```sh
   # Ubuntu 24.04 / Debian 13
   sudo apt update
   sudo apt install -y nftables
   ```

   ```sh
   # AlmaLinux 9 / CentOS Stream 10
   sudo dnf install -y nftables
   ```

   Для backend `iptables` установите пакеты для выбранной системы:

   ```sh
   # Ubuntu 24.04 / Debian 13
   sudo apt update
   sudo apt install -y iptables ipset
   ```

   Пакет `iptables` также устанавливает команду `ip6tables` ([Ubuntu docs](https://documentation.ubuntu.com/security/security-features/network/firewall/)). Для AlmaLinux 9
   и CentOS Stream 10:

   ```sh
   sudo dnf install -y iptables-nft ipset
   ```

   В RHEL-подобных системах эти совместимые пакеты объявлены устаревающими
   ([Red Hat docs](https://docs.redhat.com/en/documentation/red_hat_enterprise_linux/9/html/9.0_release_notes/deprecated_functionality));
   для новой установки предпочтителен `nftables`.
4. Если выбрали firewall-действие, задайте **Срок блокировки**. Можно оставить
   срок сервера, выбрать готовое значение или ввести своё, например `15m` или
   `2h30m`. «Срок сервера» — это общий параметр `block_duration` в конфигурации;
   если он не задан, используется значение по умолчанию — `5m` (5 минут). Срок, указанный
   для правила, переопределяет общий `block_duration`. Бессрочный срок поддерживается
   только для `nftables`.
5. Нажмите **Сохранить**. При включении `nftables`/`iptables` подтвердите
   предупреждение о реальных блокировках. Следуйте показанному статусу: при
   backend state
   `auto_apply` UI пытается применить настройки и сообщает **Настройки
   применены**, когда служба подтверждает результат. Если UI явно показывает
   команду `sudo systemctl restart logban`, выполните её на сервере. Если UI
   сообщает, что служба пока не подтвердила применение, проверьте состояние и
   журнал службы, прежде чем считать настройку завершённой.
6. Откройте **Обзор**, **Инциденты**, **Логи** и **Блокировки**. Отправьте к
   сайту несколько запросов, соответствующих условию, и дождитесь появления
   строки события. Для консольной проверки используйте:

```sh
sudo -u logban /usr/local/bin/logban monitor --once --limit 20
sudo journalctl -u logban.service -n 100 --no-pager
```

При добавлении источника UI создаёт выключенное (`enabled: false`) базовое
правило `dry_run`: rate, `path_regex: ".*"`, окно `1m`, порог `100`,
`group_by: ip`. Это заготовка, а не включённая защита: отдельно включите её
или отредактируйте условия и порог в **Настройки → Правила**.

## Вариант B: CLI

Откройте `/etc/logban/config.json` и укажите именованный источник и правило:

```json
{
  "log_sources": {
    "web_access": {
      "path": "/var/log/nginx/access.log",
      "format": "nginx_combined"
    }
  },
  "start_position": "end",
  "block_mode": "dry_run",
  "engine": {
    "ignore_ips": [],
    "rules": [
      {
        "id": "web-home-burst",
        "enabled": true,
        "type": "rate",
        "action": "dry_run",
        "log_source": "web_access",
        "path_regex": "^/$",
        "window": "5s",
        "threshold": 100,
        "group_by": "ip",
        "ignore_ips": []
      }
    ]
  }
}
```

Пример выше использует режим наблюдения. После проверки замените у конкретного правила
`"action": "dry_run"` на один из двух firewall-backend и добавьте срок, например:

```json
"action": "nftables",
"block_duration": "15m",
"group_by": "ip"
```

Вместо `nftables` можно указать `iptables` (iptables+ipset, при установленных
`iptables`, `ip6tables` и `ipset`; команды установки приведены выше).
`block_duration` задаёт время блокировки;
если у правила параметр не задан, применяется общий верхнеуровневый
`block_duration`; если не задан `block_duration`, используется `5m`. Для iptables+ipset
действует максимум 596 ч 31 мин 23 с; бессрочные блокировки доступны только в
nftables.
В текущей версии явный action правила выполняется и при `block_mode: "dry_run"`, так
что замена на `nftables` или `iptables` действительно включает блокирование
этого правила. Примените ручное изменение перезапуском ниже.

Примените ручное изменение перезапуском daemon, выполнив команду:

```sh
sudoedit /etc/logban/config.json
sudo systemctl restart logban
sudo systemctl status logban --no-pager
```

`path_regex` сопоставляется с URL path без query string; для query используйте
`query_regex`. `start_position: end` читает новые строки, а `beginning` — журнал
с начала. `ignore_ips` принимает адреса и CIDR; исключённые запросы остаются в
статистике, но не участвуют в окне правила.


Сценарий настройки правил и блокировок выполнен, если одновременно выполняются условия:

- источник отображается в **Источники логов** без ошибки доступа;
- UI подтвердил применение либо показал команду restart и после её выполнения
  служба перешла в рабочее состояние;
- `monitor --once` показывает источник и правило;
- после тестового запроса событие появляется в **Инциденты**/журнале, а в
  **Блокировки** нет активного firewall lease для `dry_run`.


## Если что-то пошло не так

Если событий нет, проверьте путь, формат и права на файл. Сверьте
`journalctl`. Не включайте firewall или soft-block, пока не проверены реальные
IP клиентов и срабатывания в `dry_run`. Для следующих шагов см. [firewall](firewall.md)
и [CAPTCHA](captcha.md).
