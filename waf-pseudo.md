```text
# Настройки WAF. Время в секундах, лимиты в запросах за секунду.

# По журналам доступа определите максимум уникальных IP за любые 24 часа.
# Задайте размер кеша с запасом относительно пика с учётом доступной памяти.
max_ips = 3_000_000

observation_time = 5
ban_duration     = 3600                                 # Общий срок блокировки — 1 час.
retry_after      = 60

ddos_threshold = 21                                 # Больше 20 запросов к главной.
ddos_window    = 10
ddos_path      = ^/$

scan_threshold = 5                                  # Все типы сканирования вместе.
scan_window    = 60

# Сигнатуры проверяются в указанном порядке.
scan_patterns[SQL]    = (?i)(\bunion\s+select\b|\bor\s+1\s*=\s*1\b|\b(sleep|benchmark)\s*\()
scan_patterns[SECRET] = (?i)(^|/)(\.env([/._-]|$)|\.(git|aws)(/|$)|proc/self|etc/passwd)
scan_patterns[ADMIN]  = (?i)^/(admin|administrator|wp-admin|phpmyadmin|manager)(/|$)

ua_patterns[BSE] = (?i)Googlebot|GoogleOther|YandexBot|YandexImages|YandexRenderResourcesBot
ua_patterns[BAI] = (?i)GPTBot|ChatGPT-User|OAI-SearchBot|PerplexityBot|ClaudeBot|Claude-SearchBot
ua_patterns[BOT] = (?i)bot|crawler|spider|slurp|headless
ua_patterns[BRO] = (?i)Firefox/|Chrome/|Safari/|Edg/|CriOS/|FxiOS/

rps_windows = [1, 3, 5, 10]
rps_limits[ALL] = 30                               # Все пропуски в PHP-FPM, включая BRO.
rps_limits[BSE] = 15                               # Поисковые системы вместе.
rps_limits[BAI] = 5                                # ИИ-боты вместе.
rps_limits[BOT] = 2                                # Остальные и неизвестные боты вместе.
# BRO — браузеры. Для них действуют DDoS и Scan, проверка квот пропускается.

# Все воркеры Nginx обращаются к одному процессу Go через /run/waf.sock.
# HTTP-обработчики работают параллельно. Каждый передаёт запрос в общий канал
# и ждёт решение в своём канале на один ответ. При отключении клиента ответ помещается в буфер.
# Одна горутина по очереди обрабатывает запросы и таймеры. Только она читает и меняет
# словари, очереди и счётчики. Между проверкой и записью другой запрос не вмешается.
# Память общая внутри процесса. У второго процесса Go будут свои независимые данные.

known_ips       = set()   # IP, для которых уже был PASS.
pending_batches = {}      # IP → запросы, ожидающие общей проверки, и время проверки.
active_blocks   = {}      # IP → причина отказа, HTTP-код и срок действия запрета.


handle_request(event)
    ip ← event.ip

    if event.type = REQUEST
        # 1. Запрос мог попасть в Nginx до срабатывания сетевого фильтра.
        request ← event.request
        block ← check_active_blocks(ip)
        if block exists → return send_reply(request, block.status_code)

        # 2. Записать обращение один раз, до ожидания и проверок.
        request ← parse_request(request)
        record_request(request)
        client ← touch_client(ip)

        # 3. Отложить ответ новому IP. Обработка следующих событий продолжается сразу.
        if ip not in known_ips → return enqueue_request(client, request)
        batch ← [request]

    else if event.type = TIMER
        # Таймер срабатывает один раз на всю очередь. Повторно запросы не регистрируем.
        pending ← pending_batches[ip]
        remove ip from pending_batches
        client ← pending.client
        batch ← pending.requests
        release_wait_slots(size(batch))

    # 4. Оба детектора видят всю очередь. До окончания проверок никто не получает PASS.
    ddos_reason ← detect_ddos(client, batch)
    scan_reason ← detect_scan(client, batch)

    if ddos_reason exists → return ban_ip(ip, batch, ddos_reason, 503)
    if scan_reason exists → return ban_ip(ip, batch, scan_reason, 403)

    # 5. Выдать решения по порядку. После первого PASS следующие запросы идут без паузы.
    for each item in batch
        if item.canceled
            finish_request(item, CANCEL)
            continue

        decision ← limit_req(item.ua_group)
        if decision = PASS and ip in ip_cache
            add ip to known_ips
        finish_request(item, decision)


check_active_blocks(ip)
    # Запросы в канале и на открытых соединениях получают тот же отказ, что и вся очередь.
    # Повторный отказ не продлевает запрет и не попадает в статистику обращений.
    block ← active_blocks[ip]
    if block is absent → return none
    if now() < block.expires_at → return block

    remove ip from active_blocks
    return none


parse_request(request)
    # Разделить путь и параметры до декодирования. В параметрах «+» означает пробел.
    path, query ← split_uri(request.original_uri)
    request.path ← decode_path(path)
    request.values ← decode_query_values(query)
    request.ua_group ← classify_user_agent(request.user_agent)
    return request


record_request(request)
    # Считаем входящее обращение, даже если позже оно получит 429 или клиент отключится.
    record_event(request.arrived_at, request.ua_group, "request")


classify_user_agent(user_agent)
    # Сначала проверяем ботов. В их User-Agent часто есть название браузера.
    if user_agent matches ua_patterns[BSE] → return BSE
    if user_agent matches ua_patterns[BAI] → return BAI
    if user_agent matches ua_patterns[BOT] → return BOT
    if user_agent matches ua_patterns[BRO] → return BRO
    return BOT                                      # Пустой или неизвестный User-Agent.


touch_client(ip)
    # LRU. Словарь находит запись по IP, двусвязный список задаёт порядок обращений.
    # В начале — IP с самым давним запросом, в конце — IP с самым свежим.
    # Перенос в конец и удаление первой записи занимают O(1).

    if ip in ip_cache
        move ip to end of ip_cache
    else
        if size(ip_cache) ≥ max_ips
            oldest_ip ← first key in ip_cache
            remove oldest_ip from ip_cache
            discard oldest_ip from known_ips      # Очередь и действующий запрет сохраняются отдельно.

        # Очередь хранит ссылку на состояние IP до выдачи последнего решения.
        if pending_batches[ip] exists
            client ← pending_batches[ip].client
        else
            client ← create_client(ip, ddos_hits = [], scan_hits = [])

        append client to ip_cache with key ip

    # При лимите 3 обращения A, B, C, A оставят B, C, A. Новый D вытеснит B.
    # Если вытесненный IP вернётся после завершения очереди, он снова считается новым.
    return ip_cache[ip]


enqueue_request(client, request)
    ip ← client.ip
    if not reserve_wait_slot() → return finish_request(request, CAPACITY)

    # Запросы на 0, 2 и 4,9 с проверяются вместе на 5-й секунде.
    # Только первый запрос создаёт таймер. Отключение клиента его не отменяет.
    if ip not in pending_batches
        deadline ← request.arrived_at + observation_time
        pending_batches[ip] ← create_batch(client, deadline, requests = [])
        schedule_event(TIMER, ip, deadline)

    append request to pending_batches[ip].requests
    # Если все получили 429 или отключились, следующее обращение начнёт новое наблюдение.



detect_ddos(client, batch)
    # Проверяем путь без параметров. / и /?ref=x учитываются вместе.
    reason ← none
    for each request in batch
        if request.path matches ddos_path
            add_hit(client.ddos_hits, request.arrived_at, ddos_threshold)
            if has_reached_threshold(client.ddos_hits, ddos_threshold, ddos_window)
                reason ← "ddos"
    return reason


detect_scan(client, batch)
    reason ← none
    for each request in batch
        # Один запрос может совпасть сразу с несколькими сигнатурами.
        matches ← []
        if any request.values match scan_patterns[SQL] → append SQL to matches
        if request.path matches scan_patterns[SECRET]  → append SECRET to matches
        if request.path matches scan_patterns[ADMIN]   → append ADMIN to matches
        if matches is empty → continue

        # В статистику идут все совпавшие типы, в окно IP — одна попытка.
        for each scan_type in matches
            record_event(request.arrived_at, request.ua_group, "hit." + lowercase(scan_type))

        add_hit(client.scan_hits, request.arrived_at, scan_threshold)
        if reason is none and has_reached_threshold(client.scan_hits, scan_threshold, scan_window)
            reason ← "scan." + lowercase(first(matches))
    return reason


add_hit(hits, arrived_at, threshold)
    # Кольцевой буфер хранит последние N меток одного IP между вызовами детектора.
    # Считаем по времени прихода, включая запросы отключившихся клиентов.
    if size(hits) = threshold → remove oldest from hits
    append arrived_at to hits


has_reached_threshold(hits, threshold, window)
    # Проверка за O(1). Метка ровно на левой границе уже вышла из окна.
    if size(hits) < threshold → return false
    return oldest(hits) > newest(hits) − window


ban_ip(ip, batch, reason, status_code)
    # Сначала запретить доступ в WAF. Следующее событие уже увидит запись в active_blocks.
    started_at ← now()
    expires_at ← started_at + ban_duration
    block ← {ip, reason, status_code, started_at, expires_at}
    active_blocks[ip] ← block
    schedule_event(EXPIRE, ip, expires_at)
    discard ip from known_ips
    record_event(started_at, first(batch).ua_group, "ban." + reason)

    # Фоновые задачи получают копии. Отказ в WAF действует и пока nftables обновляется.
    run_in_background(apply_firewall_block, copy(block))
    run_in_background(save_ban_once, copy(block))  # При ошибке повторять до expires_at.

    for each request in batch
        if request.canceled → finish_request(request, CANCEL)
        else → finish_request(request, status_code)


limit_req(ua_group)
    # Одна горутина проверяет квоту и учитывает пропуск до перехода к следующему запросу.
    admitted_at ← now()
    advance_windows(admitted_at)

    if ua_group ≠ BRO
        if has_reached_limit(ALL)      → return reject_by_limit(ALL)
        if has_reached_limit(ua_group) → return reject_by_limit(ua_group)

    # Только разрешённые запросы расходуют квоту. Время учитываем в момент допуска.
    append (admitted_at, ua_group) to passed_requests
    for each window in rps_windows
        counts[window][ALL] += 1
        counts[window][ua_group] += 1
    return PASS


advance_windows(admitted_at)
    # У каждого окна своя позиция в общей очереди пропусков.
    for each window in rps_windows
        cutoff ← admitted_at − window
        while get_first_event(window) exists and get_first_event(window).time ≤ cutoff
            ua_group ← get_first_event(window).ua_group
            counts[window][ALL] -= 1
            counts[window][ua_group] -= 1
            advance_cursor(window)

    # Каждое событие выходит из каждого окна один раз. В среднем O(1) на пропуск.
    remove events before cursor(max(rps_windows)) from passed_requests
    # Текущий RPS группы = counts[window][group] / window.


has_reached_limit(group)
    # За 1 с прошли 9 запросов Google и 6 Яндекса. Следующий BSE получает 429.
    # При 30 пропусках за 1 с следующий бот получает 429, а BRO проходит.
    for each window in rps_windows
        limit ← rps_limits[group] × window
        if counts[window][group] ≥ limit → return true
    return false


reject_by_limit(group)
    # Отказ действует только на текущий запрос. Адрес сохраняет доступ по квоте.
    return {type: rate_limit, group: group, status_code: 429}


finish_request(request, decision)
    # Сохраняем один итог и сообщаем ожидающему обработчику, что ответ готов.
    record_event(now(), request.ua_group, get_event_name(decision))
    send_reply(request, decision)


send_reply(request, decision)
    # HTTP-обработчик забирает решение и вызывает send_response.
    # Запись единственного ответа в буфер не требует ожидания клиента.
    send decision to request.reply_channel


# Nginx передаёт динамические запросы через внутренний /index.php в /run/waf.sock.
# X-Client-IP берётся из $remote_addr, X-Original-URI из $request_uri.
# Статику Nginx отдаёт напрямую. Тело запроса сохраняет для PHP-FPM.

send_response(decision)
    # Только PASS открывает внутренний @backend с директивой internal.
    # Именованный переход сохраняет исходный метод, параметры и тело POST.
    if decision = PASS        → return 200 with "X-Accel-Redirect: @backend"
    if decision = CAPACITY    → return 503
    if decision = CANCEL      → stop
    if decision is rate_limit → return 429 with "Retry-After: " + retry_after
    return decision                                 # 503 для DDoS, 403 для Scan.
    # При недоступности WAF или тайм-ауте Nginx возвращает 502 или 504.


start_waf()
    ip_cache ← create_lru_cache()
    compile_patterns(ddos_path, scan_patterns, ua_patterns)
    active_blocks ← load_active_bans()              # SQLite. Для ddos восстановить 503, для scan — 403.
    for each block in active_blocks
        schedule_event(EXPIRE, block.ip, block.expires_at)
    load_current_minute_stats()
    sync_nftables(active_blocks)
    start_http_handlers()

    # Время прихода фиксируем при постановке запроса в канал.
    # События идут по времени, при совпадении таймер срабатывает первым.
    repeat
        event ← next_event()
        if event.type = EXPIRE
            # Освобождаем память даже для IP, которые больше не обращались.
            if active_blocks[event.ip] exists and active_blocks[event.ip].expires_at = event.time
                remove event.ip from active_blocks
        else if event.type = FLUSH
            # Раз в секунду передаём отдельную копию счётчиков одному фоновому писателю.
            send snapshot(changed_counters) to stats_writer
            clear changed_counters
        else
            handle_request(event)


apply_firewall_block(block)
    # Сетевой фильтр Linux отбрасывает новые подключения без HTTP-ответа.
    # Срок в nftables заканчивается одновременно с запретом в WAF.
    remaining_time ← block.expires_at − now()
    if remaining_time > 0
        add block.ip to nftables_banned_ips for remaining_time
    on failure → retry until block.expires_at

    # По истечении срока nftables удаляет адрес из набора автоматически.


# Правило nftables на входе HTTP и HTTPS. Выполняется до Nginx.
filter_web_connection(connection)
    # По уже открытым соединениям Nginx может вернуть 403 или 503.
    if connection is new and connection.source_ip in nftables_banned_ips
        drop connection


flush_stats(snapshot)
    # Раз в секунду сохраняем абсолютные значения изменившихся счётчиков.
    # Повторная запись по тому же ключу заменяет значение.
    for each counter in snapshot
        save_count(counter.minute, counter.ua_group, counter.event, counter.count)


# SQLite · Doctrine YAML
# ua_group — BRO, BSE, BAI или BOT. ALL рассчитывается суммированием.
# Вход — request. Итог — pass, rate.ALL, rate.BSE, rate.BAI, rate.BOT,
# deny.ddos, deny.scan, capacity или cancel.
# Совпадения — hit.sql, hit.admin, hit.secret.
# Блокировки — ban.ddos, ban.scan.sql, ban.scan.admin, ban.scan.secret.

Ban:
  type: entity
  table: bans
  id:
    ip:      { type: string, length: 15 }
    started: { type: datetime_immutable }
  fields:
    expires: { type: datetime_immutable }
    reason:  { type: string, length: 32 }
  indexes:
    by_expiry: { columns: [expires] }

Stat:
  type: entity
  table: stats
  id:
    minute:   { type: datetime_immutable }
    ua_group: { type: string, length: 3 }
    event:    { type: string, length: 32 }
  fields:
    count:  { type: integer }
```
