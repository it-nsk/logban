# LogBan и Docker

Единственная поддерживаемая схема для Docker — **LogBan как служба systemd
на Linux-хосте и Nginx в контейнере**. LogBan читает файлы через inotify
и применяет правила блокировки на хосте, если блокировка включена.

## Подключение существующего Nginx

Подключите локальный каталог хоста к контейнеру Nginx через bind mount.
Монтируйте весь каталог, чтобы при ротации LogBan мог открыть новый файл.

```yaml
services:
  nginx:
    volumes:
      - /srv/logban/nginx-logs:/var/log/nginx
```

Убедитесь, что Nginx пишет access.log и error.log в этот каталог.
Одного вывода в stdout и stderr недостаточно. Дайте пользователю
`logban` права на проход по каталогам и чтение текущих и новых файлов.

При первой установке LogBan выполняет `nginx -T` на хосте и не обнаруживает
конфигурацию внутри контейнера. Для одного журнала в формате combined
передайте установщику `--log-file /srv/logban/nginx-logs/access.log`.
Для обоих журналов укажите пути хоста в `log_sources` по образцу
[конфигурации](../examples/docker-nginx-host/logban.config.json).
Доступ к Docker socket и конфигурации Nginx для чтения файлов не нужен.

## Проверка на чистом стенде

Готовый стенд находится в [examples/docker-nginx-host](../examples/docker-nginx-host).
В нём Nginx слушает `127.0.0.1:18080`, а журналы хранятся на хосте в
`/srv/logban/nginx-logs`.

Для стенда используйте опубликованный релиз LogBan с архивом
`logban-linux-amd64.tar.gz`. Получите соответствующие исходники. Все команды
ниже выполняются из корня этого checkout; на сервере должны быть Docker Engine
и Docker Compose plugin:

```sh
release_tag=v0.8.27
git clone --depth 1 --branch "$release_tag" \
  https://github.com/it-nsk/logban.git logban
cd logban
```

### Запуск Nginx и установка LogBan

Создайте каталог журналов и запустите примерный Nginx:

```sh
sudo install -d -m 0755 /srv/logban/nginx-logs
sudo docker compose -f examples/docker-nginx-host/compose.yaml up -d
curl -fsS http://127.0.0.1:18080/
```

На минимальном CentOS Stream 10 для публикации портов Docker может потребоваться
пакет `iptables-nft`:

```sh
sudo dnf install -y iptables-nft
```

Команды ниже заменяют `/etc/logban/config.json` целиком. На действующем
сервере добавьте нужные источники и правила в существующую конфигурацию.

```sh
sudo bash scripts/install.sh --version "$release_tag" --with-web --no-start
sudo install -o root -g logban -m 0640 \
  examples/docker-nginx-host/logban.config.json /etc/logban/config.json
sudo setfacl -m u:logban:rx,d:u:logban:r-- /srv/logban/nginx-logs
sudo setfacl -m u:logban:r-- /srv/logban/nginx-logs/{access,error}.log
sudo bash scripts/install.sh --version "$release_tag" --with-web
```

Пакет `acl` нужен для `setfacl`. В конфигурации пути должны быть путями хоста,
например `/srv/logban/nginx-logs/access.log` и `error.log`. Убедитесь, что
служба `logban` может читать каталог и файлы после ротации. Пример работает в
`dry_run`; после 10 запросов к `/` за 5 секунд и запроса к отсутствующему файлу
проверьте срабатывания:

```sh
for i in 1 2 3 4 5 6 7 8 9 10; do curl -fsS http://127.0.0.1:18080/ >/dev/null; done
curl -sS -o /dev/null http://127.0.0.1:18080/nginx/error
sudo journalctl -u logban.service -n 50 --no-pager
```

Ожидаются правила `docker-nginx-access-burst` и `docker-nginx-error-probe`.

## Проверка перед включением блокировок

Пример проверяет наблюдение в `dry_run`. Оба правила также используют
`dry_run`. Проверьте чтение после ротации и убедитесь, что за CDN или
reverse proxy в журнал попадает реальный IP клиента. Для опубликованных
портов в bridge-сети проверьте блокировку с отдельной машины. При ограничении
по портам в цепочке `FORWARD` учитывайте порт контейнера после DNAT.
Подробнее в [документации firewall](firewall.md).

## Экспериментальный профиль — не рекомендуется

Профиль Compose `container-logban` запускает сам LogBan в контейнере
для наблюдения в `dry_run` на Linux amd64. Он отключён по умолчанию,
не поддерживается и исключён из матрицы тестирования. Профиль не настраивает
firewall хоста, systemd, веб-панель или soft-block.
