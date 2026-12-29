```go
// Настройки одного процесса WAF.
const (
    observation_time = 5 * time.Second // Длительность наблюдения за новым IP.
    ban_duration     = time.Hour       // Срок запрета в WAF и nftables.
    retry_after      = 60              // Пауза в секундах до повторного запроса после 429.
    max_ips          = 3_000_000       // Вместимость кеша статистики по IP.
    ddos_threshold   = 21              // Число обращений к защищаемому пути для блокировки.
    ddos_window      = 10 * time.Second // Глубина окна DDoS.
    ddos_path        = "^/$"           // Путь без параметров запроса.
    scan_threshold   = 5               // Число подозрительных запросов для блокировки.
    scan_window      = time.Minute     // Глубина окна сканирования.
)

// После запуска эти настройки доступны всем горутинам только для чтения.
var rps_windows = []int{1, 3, 5, 10} // Длительности скользящих окон в секундах.
var rps_limits = map[string]int{    // Лимиты пропусков в секунду.
    "ALL": 30, // Все группы, включая браузеры BRO.
    "BSE": 15, // Поисковые системы.
    "BAI": 5,  // ИИ-боты.
    "BOT": 2,  // Прочие боты и неизвестные клиенты.
}

// TODO: перенести из waf-pseudo.md сигнатуры сканирования и шаблоны User-Agent.
...

// Все воркеры Nginx обращаются к одному процессу Go.
// Его горутины видят общие переменные. У другого процесса будет своя копия.
// Чтение и изменение этих структур выполняются под одним мьютексом.
var state_mutex sync.Mutex                   // Синхронизация доступа к общей памяти.
var known_ips = map[string]bool{}            // IP, получившие PASS.
var statistics = map[string]*Statistics{}    // IP → время первого обращения и история запросов.
var active_blocks = map[string]Block{}       // IP → причина, HTTP-код и срок запрета.
var passed_requests RateWindows              // Общие и групповые окна пропусков.

// TODO: описать Statistics, Block, RateWindows и порядок вытеснения IP из кеша.
...

func main() {
    // TODO: подготовить шаблоны, восстановить запреты из SQLite, сверить с nftables.
    ...

    // Единая точка входа для Nginx. HTTP-сервер сам запускает горутины.
    http.HandleFunc("/", handle_request)

    // TODO: открыть /run/waf.sock, запустить http.Serve и обработать ошибки.
    ...
}

// Параметры и локальные переменные принадлежат конкретному вызову.
// response — интерфейс ответа Nginx, request — входящий HTTP-запрос.
// request.ip — сокращение для адреса из заголовка, который задаёт сам Nginx.
func handle_request(response http.ResponseWriter, request *http.Request) {
    // Запрос мог попасть в Nginx до срабатывания сетевого фильтра.
    state_mutex.Lock()

    // block — копия действующего запрета для ответа после освобождения мьютекса.
    if block := check_active_blocks(request.ip); block != nil {
        state_mutex.Unlock()
        deny_request(response, block.status_code)
        return
    }

    // 1. Для нового IP все запросы попадают в ожидание для проверки на всплеск.
    //    Время отсчитываем от первого обращения. Следующие его не продлевают.
    //    IP становится known только перед выходом из handle_request через PASS.

    // Дополняем запрос путём, параметрами и группой BRO, BSE, BAI или BOT.
    parse_request(request)

    // client — локальная ссылка на общую статистику IP.
    // Записываем запрос один раз. first_seen — время начала наблюдения.
    client := record_request(request)

    if !known_ips[request.ip] {
        // wait_until — локальная копия общей для этого IP границы ожидания.
        wait_until := client.first_seen.Add(observation_time)
        state_mutex.Unlock()

        // Ждёт только текущая горутина. Другие продолжают записывать запросы.
        time.Sleep(time.Until(wait_until))

        state_mutex.Lock()
        // За время ожидания другая горутина могла запретить доступ всей группе.
        // block — уже принятое решение. Не продлеваем запрет и не считаем запрос повторно.
        if block := check_active_blocks(request.ip); block != nil {
            state_mutex.Unlock()
            deny_request(response, block.status_code)
            return
        }
    }

    // 2. Проверяем DDoS. Детекторы обрабатывают накопленные обращения по времени прихода.
    // TODO: учитывать каждое обращение один раз, включая запросы отключившихся клиентов.
    if detect_ddos(client) {
        ban_ip(request.ip, "ddos", 503, ban_duration)
        state_mutex.Unlock()
        deny_request(response, 503)
        return
    }

    // 3. Проверяем сканирование. Несколько совпадений в запросе дают одну попытку.
    // reason — причина запрета с типом обнаруженного сканирования.
    if reason := detect_scan(client); reason != "" {
        ban_ip(request.ip, reason, 403, ban_duration)
        state_mutex.Unlock()
        deny_request(response, 403)
        return
    }

    // 4. Проверяем квоты и сразу учитываем пропуск под тем же мьютексом.
    // Отключившийся клиент не расходует квоту бэкенда.
    if request.Context().Err() != nil {
        state_mutex.Unlock()
        return
    }

    if !limit_req(request.ua_group) {
        state_mutex.Unlock()
        response.Header().Set("Retry-After", strconv.Itoa(retry_after))
        deny_request(response, 429)
        return
    }

    // 5. PASS. Только теперь следующие запросы IP могут проходить без ожидания.
    known_ips[request.ip] = true
    state_mutex.Unlock()

    // Nginx передаёт исходный запрос во внутренний location @backend.
    response.Header().Set("X-Accel-Redirect", "@backend")
    response.WriteHeader(200)
}

// TODO: check_active_blocks — вернуть действующий запрет, удалить истёкший.
// TODO: parse_request — разобрать URI и классифицировать только по User-Agent.
// TODO: record_request — обновить статистику и LRU, сохранить состояние ожидающих IP.
// TODO: если все запросы получили отказ или отменены, сбросить начало наблюдения.
// TODO: detect_ddos и detect_scan — реализовать скользящие окна и учёт совпадений.
// TODO: ban_ip — сразу обновить active_blocks и удалить IP из known_ips.
// TODO: передать копию запрета фоновому обработчику nftables и SQLite.
// TODO: limit_req — учесть BRO в ALL без отказа по квоте, проверить оба лимита ботов.
// TODO: deny_request — отправить HTTP-ответ без X-Accel-Redirect.
// TODO: сохранять статистику в фоне, передавая копии счётчиков без сетевого или дискового ввода-вывода под мьютексом.
...
```
