function initRules(samples, sourceList) {
  // ipset rejects timeouts larger than INT_MAX/HZ (on supported hosts, this
  // is 2,147,483 seconds). Keep the UI below that hard kernel limit.
  const ipsetMaxTimeoutSeconds = 2147483;
  const get = id => document.getElementById('rule-' + id);
  const form = get('form');
  // Validation is performed explicitly in the submit handler so an invalid
  // hidden control can never make the Save button appear to do nothing.
  form.noValidate = true;
  const saveButton = get('save');
  // Bootstrap's modal can retain native constraint-validation state for a
  // hidden field. Submit explicitly so clicking Save always reaches our
  // validation and API error handling instead of failing silently.
  saveButton.type = 'button';
  saveButton.addEventListener('click', () => {
    form.dispatchEvent(new Event('submit', {cancelable: true}));
  });
  const modal = bootstrap.Modal.getOrCreateInstance(get('modal'));
  const yamlButton = document.getElementById('yaml-edit');
  const yamlModal = bootstrap.Modal.getOrCreateInstance(document.getElementById('yaml-modal'));
  const yamlForm = document.getElementById('yaml-form');
  let yamlRevision = '';
  let yamlSaving = false;
  async function checkYAMLAvailability() {
    yamlButton.hidden = true;
    if (!editable) return;
    try {
      await requestAPI('config/yaml');
      yamlButton.hidden = false;
    } catch { /* JSON 0.8 configurations do not expose the YAML editor. */ }
  }
  yamlButton.addEventListener('click', async () => {
    yamlButton.disabled = true;
    try {
      const yamlDoc = await requestAPI('config/yaml');
      yamlRevision = yamlDoc.revision;
      document.getElementById('yaml-content').value = yamlDoc.content;
      document.getElementById('yaml-confirm-firewall').checked = false;
      document.getElementById('yaml-error').hidden = true;
      yamlModal.show();
    } catch (error) {
      document.getElementById('status').textContent = error.message;
    } finally { yamlButton.disabled = false; }
  });
  yamlForm.addEventListener('submit', async event => {
    event.preventDefault();
    if (yamlSaving) return;
    yamlSaving = true;
    const save = document.getElementById('yaml-save');
    const feedback = document.getElementById('yaml-error');
    save.disabled = true;
    feedback.hidden = true;
    try {
      const preview = await requestAPI('config/yaml', 'PUT', {
        revision: yamlRevision,
        content: document.getElementById('yaml-content').value,
        confirm_real_blocks: document.getElementById('yaml-confirm-firewall').checked
      });
      configState = await requestAPI('config');
      yamlRevision = preview.revision;
      document.dispatchEvent(new Event('logban-config'));
      void showConfigApplyStatus(configState);
      yamlModal.hide();
      document.getElementById('status').textContent = 'YAML 0.9 сохранён и проверен. Источники: ' + preview.sources.length + ', правила: ' + preview.rules.length + ', действия: ' + preview.actions.length + '.';
    } catch (error) {
      feedback.textContent = error.status === 409 ? 'Конфигурация изменилась в другом окне. Закройте редактор и загрузите актуальный YAML.' :
        error.message.includes('requires explicit confirmation') ? 'Для включения новых или изменённых правил firewall отметьте подтверждение выше и повторите сохранение.' : error.message;
      feedback.hidden = false;
    } finally {
      yamlSaving = false;
      save.disabled = false;
    }
  });
  checkYAMLAvailability();
  const pager = createTablePager(get, render);
  const defaults = {
    id: '', enabled: true, source: '', path: '^/', query: '', statuses: '',
    window: '1s', threshold: 20, group: 'ip', unique: '', action: 'dry_run', command: '', blockDuration: '', captchaTTL: '', repeatBlockMultiplier: 1, repeatBlockMaxDuration: ''
  };
  const sampleSources = new Map(sourceList.map(source => [source.name, source.path]));
  let rules = [];
  let original = null;
  let returnFocus;
  let editable = document.body.dataset.page !== 'panel';
  let captchaDomainsLoaded = false;
  function loadCaptchaDomains() {
    if (captchaDomainsLoaded) return;
    captchaDomainsLoaded = true;
    requestAPI('captcha/domains').then(domains => {
      const select = get('captcha-domains');
      for (const host of domains) {
        if (![...select.options].some(option => option.value === host)) select.add(new Option(host, host));
      }
    }).catch(() => { get('captcha-prepare-status').textContent = 'Не удалось получить список доменов; введите домен вручную.'; });
  }
  get('captcha-domains').addEventListener('change', () => { get('captcha-host').value = get('captcha-domains').value; });
  get('captcha-prepare').addEventListener('click', async () => {
    const status = get('captcha-prepare-status');
    const source = get('source').value;
    const currentSite = Object.entries(configState.config.soft_block?.sites || {}).find(([, site]) => site.log_sources.includes(source));
    const host = get('captcha-host').value.trim().toLowerCase();
    if (currentSite) {
      updateCaptchaSetup();
      status.textContent = 'Выбран существующий сайт: ' + currentSite[1].hosts.join(', ') + '. Проверьте подключение Nginx и сохраните правило.';
      return;
    }
    if (!host) { status.textContent = 'Укажите домен сайта.'; return; }
    get('captcha-prepare').disabled = true;
    try {
      await saveConfig({prepare_captcha:{source, host, cookie_ttl:get('captcha-ttl').value, include_subdomains:get('captcha-subdomains').checked}});
      get('source').value = source;
      updateCaptchaSetup();
      status.textContent = 'Конфигурация сохранена. Выполните команды ниже, затем сохраните правило.';
      get('captcha-prepare').hidden = true;
    } catch (error) { status.textContent = 'Не удалось подготовить CAPTCHA: ' + error.message; }
    finally { get('captcha-prepare').disabled = false; }
  });
  get('captcha-extend-button').addEventListener('click', async () => {
    const status = get('captcha-prepare-status');
    const source = get('source').value;
    const site = Object.entries(configState.config.soft_block?.sites || {}).find(([, item]) => item.log_sources.includes(source));
    if (!site) { status.textContent = 'Сайт CAPTCHA не найден; обновите страницу.'; return; }
    get('captcha-extend-button').disabled = true;
    try {
      await saveConfig({captcha_subdomains:{site:site[0], host:get('captcha-extend-host').value}});
      updateCaptchaSetup();
      status.textContent = 'Поддомены добавлены. Создайте и подключите новые Nginx-файлы по инструкции ниже.';
    } catch (error) { status.textContent = 'Не удалось добавить поддомены: ' + error.message; }
    finally { get('captcha-extend-button').disabled = false; }
  });
  let historyStatus = {configured: false, reason: 'Исторический анализ проверяется…', rules: {}};

  async function loadHistoryStatus() {
    try {
      historyStatus = await requestAPI('history/rewrite-status');
    } catch (error) {
      historyStatus = {configured: false, reason: 'Не удалось проверить доступность архивного пересчёта: ' + error.message, rules: {}};
    }
    if (!historyStatus.configured) {
      get('status').textContent = 'Пересчёт по архиву недоступен: ' + historyStatus.reason;
    } else if (rules.length && !Object.values(historyStatus.rules || {}).some(status => status.ready)) {
      const reasons = [...new Set(Object.values(historyStatus.rules).map(status => status.reason).filter(Boolean))];
      get('status').textContent = 'Пересчёт по архиву недоступен: ' + reasons.join(' ');
    }
    render();
  }

  function readRules() {
    const data = uiRules();
    if (!Array.isArray(data) || !data.every(rule => rule && typeof rule.id === 'string')) {
      throw new Error('Не удалось прочитать сохранённые правила.');
    }
    return data;
  }

  function refresh() {
    try {
      rules = readRules();
    } catch {
      get('status').textContent = 'Не удалось прочитать правила из хранилища браузера.';
    }
    render();
  }

  function iconButton(icon, label, style) {
    const button = document.createElement('button');
    button.type = 'button';
    button.className = 'btn btn-sm ' + style;
    button.setAttribute('aria-label', label);
    const glyph = document.createElement('i');
    glyph.className = 'bi bi-' + icon;
    glyph.setAttribute('aria-hidden', 'true');
    button.append(glyph);
    return button;
  }

  function render() {
    const list = get('list');
    list.replaceChildren();
    get('count').textContent = rules.length;
    get('add').hidden = !editable;
    get('actions').hidden = !editable;
    for (const rule of pager.rows(rules)) {
      const row = list.insertRow();
      const name = document.createElement('button');
      name.type = 'button';
      name.className = 'btn btn-link text-start p-0 fw-semibold font-monospace';
      name.textContent = rule.id;
      name.dataset.ruleId = rule.id;
      name.addEventListener('click', () => open(rule));
      row.insertCell().append(name);
      row.insertCell().textContent = rule.source;
      const condition = rule.type === 'cardinality' ? 'уникальных значений' : 'событий';
      row.insertCell().textContent = rule.threshold === 1 ? 'Одно совпадение' : rule.threshold + ' ' + condition + ' / ' + rule.window;
      const actionCell = row.insertCell();
      const actionName = Array.from(get('action').options).find(option => option.value === rule.action)?.text ?? rule.action;
      actionCell.textContent = actionName;
      if (rule.action === 'nftables' || rule.action === 'iptables' || rule.action === 'custom' || rule.action?.startsWith('custom:')) {
        const settings = document.createElement('small');
        settings.className = 'd-block text-body-secondary';
        const duration = formatDuration(rule.blockDuration || configState.config.block_duration || '') || 'срок сервера';
        const repeat = Number(rule.repeatBlockMultiplier) > 1
          ? ` · Повтор ×${rule.repeatBlockMultiplier}, макс. ${formatDuration(rule.repeatBlockMaxDuration)}` : '';
        settings.textContent = `Срок: ${duration}${repeat}`;
        actionCell.append(settings);
      }

      const state = row.insertCell();
      const label = document.createElement('label');
      label.className = 'form-check form-switch mb-0 text-nowrap';
      const toggle = document.createElement('input');
      toggle.type = 'checkbox';
      toggle.className = 'form-check-input';
      toggle.setAttribute('role', 'switch');
      toggle.setAttribute('aria-label', 'Включено — ' + rule.id);
      toggle.checked = rule.enabled;
      toggle.disabled = !editable;
      toggle.addEventListener('change', () => {
        const index = row.sectionRowIndex;
        commit(rule, {...rule, enabled: toggle.checked});
        list.querySelectorAll('input')[index]?.focus();
      });
      label.append(toggle, rule.enabled ? 'Включено' : 'Выключено');
      state.append(label);

      if (editable) {
        const cell = row.insertCell();
        cell.className = 'text-end text-nowrap';
        const edit = iconButton('pencil', 'Редактировать ' + rule.id, 'btn-outline-secondary');
        edit.addEventListener('click', () => open(rule));
        const availability = historyStatus.rules?.[rule.id] || {ready: false, reason: historyStatus.configured ? 'Для этого правила не удалось определить доступность архивов.' : historyStatus.reason};
        const history = iconButton('clock-history', availability.ready ? 'Пересчитать правило по архивам и снимку текущего лога.' : availability.reason, 'btn-outline-secondary');
        history.disabled = !availability.ready;
        history.addEventListener('click', async () => {
          let activeJob = null;
          let cancelled = false;
          const cancel = iconButton('x-lg', 'Отменить пересчёт «' + rule.id + '»', 'btn-outline-danger');
          cancel.hidden = true;
          cancel.addEventListener('click', async () => {
            if (!activeJob || cancel.disabled) return;
            cancel.disabled = true;
            try {
              await requestAPI('history/jobs/' + encodeURIComponent(activeJob.id) + '/cancel', 'POST', {});
              cancelled = true;
              get('status').textContent = 'Отмена пересчёта «' + rule.id + '»…';
            } catch (error) {
              cancel.disabled = false;
              get('status').textContent = error.message;
            }
          });
          history.after(cancel);
          try {
            history.disabled = true;
            let job = activeJob = await requestAPI('history/rules/' + encodeURIComponent(rule.id) + '/rewrite', 'POST', {});
            history.hidden = true;
            cancel.hidden = false;
            const status = get('status');
            while (job.state === 'queued' || job.state === 'running') {
              const stage = job.progress.stage || 'ожидание';
              const done = Number(stage === 'analyze' ? job.progress.processed || 0 : job.progress.lines || 0);
              const total = Number(stage === 'analyze' ? job.progress.parsed || 0 : job.progress.total_lines || 0);
              const percent = total > 0 ? Math.min(99, Math.round(done * 100 / total)) : null;
              status.textContent = cancelled ? 'Отмена пересчёта «' + rule.id + '»…' :
                'Пересчёт «' + rule.id + '»: ' + stage + (percent == null ? '' : ' · ' + percent + '%') + ' · распознано ' + job.progress.parsed;
              await new Promise(resolve => setTimeout(resolve, 1000));
              const jobs = await requestAPI('history/jobs');
              job = jobs.find(current => current.id === job.id);
              if (!job) throw new Error('Задача пересчёта больше недоступна.');
            }
            if (!job.result) throw new Error(job.error || 'Пересчёт завершился без результата.');
            const result = job.result;
            status.textContent = 'Пересчёт «' + rule.id + '» · источник ' + job.request.source_id +
              ' · период ' + result.first_event + ' — ' + result.last_event +
              ' · строк: ' + result.lines + ' · распознано: ' + result.parsed +
              ' · некорректных: ' + result.malformed + ' · срабатываний: ' + result.detections;
          } catch (error) { get('status').textContent = error.message; }
          finally { history.hidden = false; history.disabled = false; cancel.remove(); }
        });
        const remove = iconButton('trash', 'Удалить ' + rule.id, 'btn-outline-danger');
        remove.addEventListener('click', () => {
          if (window.confirm('Удалить правило «' + rule.id + '»?')) commit(rule, null);
        });
        const actions = document.createElement('div');
        actions.className = 'd-inline-flex gap-1';
        actions.append(edit, history, remove);
        cell.append(actions);
      }
    }
    if (!rules.length) {
      const cell = list.insertRow().insertCell();
      cell.colSpan = editable ? 6 : 5;
      cell.className = 'text-body-secondary';
      cell.textContent = 'Правила пока не добавлены.';
    }
  }

  function updateActionOptions(selected) {
    const select = get('action');
    select.replaceChildren();
    for (const action of window.logbanActions()) {
      const label = action.enabled ? action.name : action.name + ' (выключено)';
      select.add(new Option(label, action.id));
    }
    if (selected && !Array.from(select.options).some(option => option.value === selected)) {
      select.add(new Option(selected, selected));
    }
    if (selected) select.value = selected;
  }

  let durationDirty = {block: false, repeat: false, ttl: false};
  function displayDurationPreset(value, presets) {
    const seconds = durationSeconds(value);
    if (seconds == null) return '';
    return presets.find(preset => durationSeconds(preset) === seconds) || '';
  }

  function open(rule) {
    if (!rule && !editable) return;
    original = rule;
    durationDirty = {block: false, repeat: false, ttl: false};
    returnFocus = rule?.id;
    const available = new Map(window.logbanSources().map(source => [source.name, source.path]));
    if (rule && !available.has(rule.source)) available.set(rule.source, sampleSources.get(rule.source) ?? '');
    get('source').replaceChildren();
    for (const [id, path] of available) get('source').add(new Option(path ? id + ' · ' + path : id, id));
    const draft = rule ?? {...defaults, source: available.keys().next().value};
    updateActionOptions(draft.action);
    for (const field of Object.keys(defaults)) {
      const input = get(field);
      if (!input) continue;
      input.disabled = !editable;
      input.setCustomValidity('');
      if (field === 'enabled') input.checked = draft.enabled;
      else if (field === 'unique') input.value = draft.type === 'cardinality' ? draft.unique : '';
      else input.value = draft[field] ?? '';
    }
    updateStateLabel();
    get('action').disabled = !editable;
    get('action').title = '';
    const duration = draft.blockDuration || '';
    const durationPreset = displayDurationPreset(duration, ['5m','15m','1h','1d','7d','24d']);
    get('block-duration').value = durationPreset || (duration === 'permanent' || !duration ? duration : 'custom');
    get('block-duration-custom').value = get('block-duration').value === 'custom' ? formatDuration(duration) : '';
    const repeatEnabled = Number(draft.repeatBlockMultiplier) > 1;
    get('repeat-enabled').checked = repeatEnabled;
    get('repeat-multiplier').value = String(repeatEnabled ? draft.repeatBlockMultiplier : 2);
    const repeatMax = draft.repeatBlockMaxDuration || '24h';
    get('repeat-max-duration').value = displayDurationPreset(repeatMax, ['15m','1h','1d','7d','24d']) || 'custom';
    get('repeat-max-custom').value = get('repeat-max-duration').value === 'custom' ? formatDuration(repeatMax) : '';
    const ttl = get('captcha-ttl');
    ttl.querySelector('[data-configured-ttl]')?.remove();
    const configuredTTL = draft.captchaTTL || configState.config.soft_block?.cookie_ttl || '30m';
    const ttlPreset = displayDurationPreset(configuredTTL, [...ttl.options].map(option => option.value));
    if (![...ttl.options].some(option => option.value === configuredTTL)) {
      const option = new Option(configuredTTL, configuredTTL);
      option.dataset.configuredTtl = '';
      ttl.add(option);
    }
    ttl.value = ttlPreset || configuredTTL;
    updateActionFields();
    get('title').textContent = !editable ? 'Просмотр правила' : rule ? 'Редактировать правило' : 'Добавить правило';
    get('save').hidden = !editable;
    get('error').hidden = true;
    modal.show();
  }

  function updateCaptchaSetup() {
    const sourceID = get('source').value;
    const source = configState.config.sources.find(item => item.id === sourceID);
    const sites = configState.config.soft_block?.sites || {};
    const site = Object.entries(sites).find(([, item]) => item.log_sources.includes(sourceID));
    const ttl = get('captcha-ttl');
    ttl.disabled = !editable;
    get('captcha-setup').hidden = !source;
    if (source) loadCaptchaDomains();
    get('captcha-extend').hidden = true;
    get('captcha-setup-link').hidden = Boolean(site);
    if (site) {
      get('captcha-source-hint').textContent = 'Сайт: ' + site[1].hosts.join(', ') + ' · источник: ' + sourceID + '. Сохраните правило для применения.';
      // Keep the selected domain editable after preparation. This is also the
      // recovery path when an operator picked the wrong vhost or host pattern.
      get('captcha-domain-fields').hidden = true;
      get('captcha-prepare').hidden = false;
      get('captcha-prepare').textContent = 'Использовать существующий CAPTCHA-сайт';
      const eligible = site[1].hosts.filter(host => !host.startsWith('*.') && !site[1].hosts.includes('*.' + host));
      get('captcha-extend-host').replaceChildren(...eligible.map(host => new Option(host, host)));
      get('captcha-extend').hidden = !eligible.length;
      renderCaptchaCommands(site[0]);
      return;
    }
    get('captcha-prepare').hidden = false;
    get('captcha-domain-fields').hidden = false;
    get('captcha-prepare').textContent = 'Подготовить конфигурацию';
    if (!source) {
      get('captcha-source-hint').textContent = 'Выберите источник access log.';
      return;
    }
    const hasResponseOrigin = source.log_format?.includes('$logban_response_origin') || source.log_format?.includes('$antiddos_response_origin');
    if (source.format !== 'nginx_custom' || !hasResponseOrigin) {
      get('captcha-setup').hidden = true;
      get('captcha-source-hint').textContent = 'Источник «' + sourceID + '» имеет формат ' + source.format + '. Выберите источник HTTP access log.';
      return;
    }
    const availableSources = captchaSources();
    const alternate = availableSources.length ? ' Для уже подключённого сайта выберите ' + availableSources.join(', ') + '.' : '';
    get('captcha-source-hint').textContent = 'Источник «' + sourceID + '» (' + source.path + ') не привязан к CAPTCHA.' + alternate;
    const existing = Object.entries(sites).find(([, item]) => item.log_sources.includes(sourceID));
    if (existing) {
      get('captcha-domain-fields').hidden = true;
      get('captcha-source-hint').textContent = 'Для этого источника уже подготовлен CAPTCHA-сайт: ' + existing[1].hosts.join(', ') + '. Используйте существующий сайт и проверьте его подключение к Nginx.';
      get('captcha-prepare').textContent = 'Использовать существующий CAPTCHA-сайт';
      renderCaptchaCommands(existing[0]);
      return;
    }
    renderCaptchaCommands(sourceID);
  }

  function renderCaptchaCommands(id) {
    const site = configState.config.soft_block?.sites?.[id];
    const hasWildcard = site?.hosts?.some(host => host.startsWith('*.'));
    const snippet = '/etc/nginx/snippets/logban-' + id + (hasWildcard ? '-subdomains' : '');
    const escapedHost = (site?.hosts?.find(host => !host.startsWith('*.')) || '').replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
    const hostNeedle = escapedHost || 'ВАШ_ДОМЕН';
    const documentText =
      '# 1. Сгенерировать Nginx-файлы для сайта ' + id + '\n' +
      'sudo /usr/local/bin/logban nginx-snippet --config /etc/logban/config.yaml --site ' + id +
      ' --output ' + snippet + ' --write\n\n' +
      (hasWildcard ? '# При обновлении существующего сайта замените старые include на новые пути ниже. Старые файлы сохранены для отката.\n\n' : '') +
      '# 2. Открыть главный конфиг Nginx. Внутри http { ... } вставить:\n' +
      '# include ' + snippet + '/http-shared.conf;\n' +
      '# include ' + snippet + '/http-site.conf;\n' +
      '# http-shared.conf подключается один раз на весь Nginx.\n' +
      'sudo nano /etc/nginx/nginx.conf\n\n' +
      '# 3. Найти активный конфиг выбранного домена и открыть его через sudo nano.\n' +
      '# Команда покажет совпадения в файлах .conf и sites-enabled. При нескольких совпадениях определите активный HTTPS server до редактирования.\n' +
      "sudo grep -R -n -E '^[[:space:]]*server_name[[:space:]]+([^;]*[[:space:]])?" + hostNeedle + "([[:space:];]|$)' /etc/nginx/sites-enabled/ /etc/nginx/conf.d/*.conf 2>/dev/null\n\n" +
      '# Откройте нужный файл командой sudo nano, указав путь из результата. Если совпадений несколько или нет — нужна проверка конфигурации Nginx.\n' +
      '# 4. В HTTPS-блоке server с listen 443 ssl; и server_name ' + (site?.hosts?.find(host => !host.startsWith('*.')) || 'вашего домена') + ' вставьте только:\n' +
      '# include ' + snippet + '/server-context.conf;\n' +
      '# Этот include вставляется между фигурными скобками server { ... }. В HTTP-блок listen 80; его не вставляйте.\n\n' +
      '# 5. Выберите только нужный динамический location (например, обработчик страницы/приложения). Не добавляйте CAPTCHA в location для статики, health-check, служебных URL и маршрутов, которые должны оставаться публичными.\n' +
      '# Если выбранный маршрут использует proxy_pass, вставьте перед proxy_pass:\n' +
      '# include ' + snippet + '/proxy-location.conf;\n' +
      '# Используйте существующий backend access_log; отдельный CAPTCHA access_log не добавляйте.\n' +
      '# proxy-location.conf не вставляйте в location с fastcgi_pass.\n\n' +
      '# Если выбранный маршрут использует fastcgi_pass, используйте вместо proxy include:\n' +
      '# include ' + snippet + '/fastcgi-location.conf;\n' +
      '# Используйте существующий backend access_log; отдельный CAPTCHA access_log не добавляйте.\n' +
      '# fastcgi-location.conf не вставляйте в location с proxy_pass.\n' +
      '# Если в выбранном location уже есть auth_request, error_page, satisfy или add_header, остановитесь и проверьте совместимость.\n' +
      '# Сохранение в nano: Ctrl+O, Enter; выход: Ctrl+X.\n\n' +
      '# 7. Добавить всех фактических worker Nginx в группу checker\n' +
      'ps -eo user:64=,comm=,args= | awk \'$2=="nginx" && /nginx: worker process/ {print $1}\' | sort -u | while IFS= read -r NGINX_WORKER; do [ -n "$NGINX_WORKER" ] && sudo usermod -a -G logban-check "$NGINX_WORKER"; done\n\n' +
      '# 8. Проверить Nginx. При ошибке исправить её до перезапуска.\n' +
      'sudo nginx -t\n\n' +
      '# 9. После успешной проверки применить изменения.\n' +
      'sudo systemctl restart nginx logban logban-challenge\n\n' +
      '# Подробные замечания и пути сгенерированных файлов:\n' +
      'sudo nano ' + snippet + '/README.txt';
    const container = get('captcha-command');
    const lines = documentText.split('\n');
    const blocks = [];
    let current = null;
    for (const line of lines) {
      if (/^# [0-9]+\./.test(line)) {
        if (current) blocks.push(current);
        current = {title: line.replace(/^# /, ''), lines: []};
      } else if (current) current.lines.push(line);
    }
    if (current) blocks.push(current);
    const manualNotice = document.createElement('div');
    manualNotice.className = 'alert alert-info mb-2';
    manualNotice.textContent = 'Автоматическое изменение конфигурации Nginx временно отключено. Сгенерируйте snippets и выполните указанные ручные шаги после проверки конфигурации.';
    container.replaceChildren(manualNotice, ...blocks.map(block => {
      const card = document.createElement('div');
      card.className = 'border rounded p-2 mb-2 bg-body';
      const title = document.createElement('div');
      title.className = 'fw-semibold mb-1';
      title.textContent = block.title;
      const isConfig = line => /^# (include|access_log) /.test(line);
      const prose = block.lines.filter(line => line.startsWith('# ') && !isConfig(line)).map(line => line.slice(2));
      const commands = block.lines.filter(line => line.trim() && !line.startsWith('# ')).join('\n').trim();
      if (prose.length) { const note = document.createElement('div'); note.className = 'small text-body-secondary mb-1'; note.textContent = prose.join(' '); card.append(note); }
      if (commands) {
        const pre = document.createElement('pre'); pre.className = 'mb-1 p-2 bg-dark text-light rounded';
        pre.style.whiteSpace = 'pre-wrap'; pre.style.overflowWrap = 'anywhere'; pre.style.wordBreak = 'break-word'; pre.style.maxWidth = '100%'; pre.style.overflowX = 'visible';
        const code = document.createElement('code'); code.textContent = commands; pre.append(code); card.append(pre);
        const copy = document.createElement('button'); copy.type = 'button'; copy.className = 'btn btn-sm btn-outline-secondary'; copy.textContent = 'Скопировать команду';
        copy.addEventListener('click', async () => { await navigator.clipboard.writeText(commands); copy.textContent = 'Скопировано'; setTimeout(() => { copy.textContent = 'Скопировать команду'; }, 1500); });
        card.append(copy);
      }
      const includes = block.lines.filter(isConfig).map(line => line.slice(2));
      if (includes.length) { const pre = document.createElement('pre'); pre.className = 'mb-1 p-2 bg-dark text-light rounded'; pre.style.whiteSpace = 'pre-wrap'; pre.style.overflowWrap = 'anywhere'; pre.style.wordBreak = 'break-word'; pre.style.maxWidth = '100%'; pre.style.overflowX = 'visible'; const code = document.createElement('code'); code.textContent = includes.join('\n'); pre.append(code); card.append(pre); const note = document.createElement('div'); note.className = 'small text-body-secondary'; note.textContent = 'Эти строки вставляются в указанный контекст Nginx; это не команды терминала.'; card.append(note); }
      card.prepend(title);
      return card;
    }));
  }

  function updateActionFields() {
    const action = get('action').value;
    const firewall = action === 'nftables' || action === 'iptables';
    get('firewall-options').hidden = !firewall;
    get('repeat-enabled').disabled = !firewall || !editable;
    const progressive = firewall && get('repeat-enabled').checked;
    get('repeat-options').hidden = !progressive;
    get('captcha-options').hidden = action !== 'soft_block';
    if (action === 'soft_block') updateCaptchaSetup();
    const configuredCustom = action.startsWith('custom:');
    get('custom-command-options').hidden = action !== 'custom';
    const permanent = get('block-duration').querySelector('option[value="permanent"]');
    if (permanent) permanent.disabled = action !== 'nftables';
    if (action === 'iptables' && get('block-duration').value === 'permanent') {
      get('block-duration').value = '';
      durationDirty.block = true;
    }
    const configured = window.logbanActions().find(item => item.id === action);
    const command = configuredCustom ? configured?.command : ({
      // Keep these examples aligned with the compatibility names used by the
      // daemon. Existing installations retain the antiddos nftables table and
      // ipset names across the LogBan rename.
      nftables: 'nft add element inet antiddos blocked_ipv4 { <IP> timeout <срок> }',
      iptables: 'ipset add antiddos_blocked_ipv4 <IP> timeout <срок>',
      soft_block: 'CAPTCHA-проверка через Nginx; cookie TTL: ' + (get('captcha-ttl').value || '30m')
    }[action]);
    get('action-command').hidden = !command;
    get('action-command').textContent = command ? 'Будет выполнено: ' + command : '';
    const custom = get('block-duration').value === 'custom';
    get('block-duration-custom').hidden = !custom || !firewall;
    get('block-duration-help').hidden = !custom || !firewall;
    get('ipset-duration-help').hidden = action !== 'iptables';
    const repeatCustom = get('repeat-max-duration').value === 'custom';
    get('repeat-max-custom').hidden = !progressive || !repeatCustom;
    if (progressive) {
      const base = get('block-duration').value === 'custom' ? (get('block-duration-custom').value || 'срок сервера') : (get('block-duration').value || 'срок сервера');
      const max = repeatCustom ? (get('repeat-max-custom').value || '…') : get('repeat-max-duration').value;
      get('repeat-help').textContent = 'Базовый срок ' + base + ', множитель ×' + get('repeat-multiplier').value + ': ' + base + ' → …; не выше ' + max + '. Серия сбрасывается через 7 дней.';
    }
  }

  async function commit(before, after) {
    if (!editable) return false;
    const inModal = get('modal').classList.contains('show');
    const feedback = inModal ? get('error') : get('status');
    try {
      const latest = readRules();
      const index = before ? latest.findIndex(rule => rule.id === before.id) : latest.length;
      if (before && JSON.stringify(latest[index]) !== JSON.stringify(before)) {
        feedback.textContent = 'Список правил изменился. Откройте правило заново.';
        feedback.hidden = false;
        refresh();
        return false;
      }
      if (after && latest.some((rule, i) => i !== index && rule.id === after.id)) {
        get('id').setCustomValidity('Правило с таким именем уже есть.');
        get('id').reportValidity();
        return false;
      }
      const next = latest.slice();
      if (after) next[index] = after;
      else next.splice(index, 1);
      await saveRule(before, after);
      rules = uiRules();
      if (after) pager.showRow(index);
      render();
      get('status').textContent = after ? 'Правило «' + after.id + '» сохранено на сервере.' : 'Правило «' + before.id + '» удалено.';
      return true;
    } catch (error) {
      feedback.textContent = error.message;
      feedback.hidden = false;
      render();
      return false;
    }
  }

  function validateRegex(field) {
    // Accept the leading case-insensitive flag used by the LogBan presets.
    try { new RegExp(get(field).value.replace(/^\(\?i\)/, '')); }
    catch { get(field).setCustomValidity('Проверьте регулярное выражение.'); }
  }

  function updateStateLabel() {
    get('state').textContent = get('enabled').checked ? 'Включено' : 'Выключено';
  }

  function durationSeconds(value) {
    const units = {ns: 1e-9, us: 1e-6, 'µs': 1e-6, ms: 1e-3, s: 1, m: 60, h: 3600, d: 86400};
    const text = value.trim().toLowerCase();
    const tokens = text.match(/(\d+(?:\.\d+)?|\.\d+)(ns|us|µs|ms|s|m|h|d)/g);
    if (!tokens || tokens.join('') !== text) return null;
    return tokens.reduce((total, token) => {
      const match = token.match(/(\d+(?:\.\d+)?|\.\d+)(ns|us|µs|ms|s|m|h|d)/);
      return total + Number(match[1]) * units[match[2]];
    }, 0);
  }

  function formatDuration(value) {
    if (value === 'permanent') return 'До ручного снятия';
    const seconds = durationSeconds(value);
    if (seconds === null) return value || '';
    let remaining = Math.ceil(seconds);
    const units = [[86400,'d'],[3600,'h'],[60,'m'],[1,'s']];
    const result = [];
    for (const [size, suffix] of units) {
      const amount = Math.floor(remaining / size);
      if (amount) result.push(amount + suffix);
      remaining %= size;
    }
    return result.join('') || '0s';
  }

  function validateIPSetDuration(value, control) {
    if (get('action').value !== 'iptables' || !value || value === 'permanent') return;
    const seconds = durationSeconds(value);
    if (seconds !== null && seconds > ipsetMaxTimeoutSeconds) {
      control.setCustomValidity('iptables+ipset поддерживает не более 596ч 31м 23с. Для более долгой блокировки выберите nftables.');
    }
  }

  get('enabled').addEventListener('change', updateStateLabel);
  get('action').addEventListener('change', updateActionFields);
  get('source').addEventListener('change', updateActionFields);
  get('captcha-ttl').addEventListener('change', () => { durationDirty.ttl = true; updateActionFields(); });
  get('block-duration').addEventListener('change', () => { durationDirty.block = true; updateActionFields(); });
  get('repeat-enabled').addEventListener('change', updateActionFields);
  get('repeat-multiplier').addEventListener('change', updateActionFields);
  get('repeat-max-duration').addEventListener('change', () => { durationDirty.repeat = true; updateActionFields(); });
  get('repeat-max-custom').addEventListener('input', () => { durationDirty.repeat = true; updateActionFields(); });
  get('block-duration-custom').addEventListener('input', () => { durationDirty.block = true; updateActionFields(); });
  form.addEventListener('input', event => event.target.setCustomValidity?.(''));
  get('add').addEventListener('click', () => open(null));
  document.addEventListener('logban-new-action', event => {
    if (!editable) return;
    open(null);
    get('action').value = event.detail.action;
    if (event.detail.command) get('command').value = event.detail.command;
    if (event.detail.alias) get('id').value = event.detail.alias.toLowerCase().replace(/[^a-z0-9]+/g, '-').replace(/^-|-$/g, '');
    updateActionFields();
  });
  form.addEventListener('submit', async event => {
    event.preventDefault();
    if (!editable) return;
    const save = saveButton;
    if (save.disabled) return;
    const rule = {...original};
    for (const field of Object.keys(defaults)) {
      // These fields are represented by separate controls and are copied below.
      if (['enabled', 'blockDuration', 'captchaTTL', 'repeatBlockMultiplier', 'repeatBlockMaxDuration'].includes(field)) continue;
      rule[field] = get(field).value.trim();
    }
    const visibleBlock = get('block-duration').value === 'custom' ? get('block-duration-custom').value.trim() : get('block-duration').value;
    rule.blockDuration = durationDirty.block || !original ? visibleBlock : (original.blockDuration || '');
    rule.repeatBlockMultiplier = get('repeat-enabled').checked ? Number(get('repeat-multiplier').value) : 1;
    const visibleRepeatMax = get('repeat-max-duration').value === 'custom' ? get('repeat-max-custom').value.trim() : get('repeat-max-duration').value;
    rule.repeatBlockMaxDuration = durationDirty.repeat || !original ? visibleRepeatMax : (original.repeatBlockMaxDuration || '');
    if (rule.repeatBlockMultiplier === 1) rule.repeatBlockMaxDuration = '';
    const durationPattern = /^(?=.*\d)(?:(?:\d+(?:\.\d+)?|\.\d+)(?:ns|us|µs|ms|s|m|h|d))+$/i;
    if (rule.blockDuration && rule.blockDuration !== 'permanent' && !durationPattern.test(rule.blockDuration)) {
      get('block-duration-custom').setCustomValidity('Укажите длительность, например 90s, 15m, 2h30m или 1.5d.');
    }
    validateIPSetDuration(rule.blockDuration, get('block-duration-custom'));
    if (rule.repeatBlockMultiplier > 1 && (!durationPattern.test(rule.repeatBlockMaxDuration) || rule.repeatBlockMaxDuration === 'permanent')) {
      get('repeat-max-custom').setCustomValidity('Укажите положительный максимальный срок, например 2h, 24h или 1.5d.');
    }
    if (rule.repeatBlockMultiplier > 1) validateIPSetDuration(rule.repeatBlockMaxDuration, get('repeat-max-custom'));
    rule.captchaTTL = durationDirty.ttl || !original ? get('captcha-ttl').value : (original.captchaTTL || configState.config.soft_block?.cookie_ttl || '');
    rule.enabled = get('enabled').checked;
    rule.threshold = Number(rule.threshold);
    if (!rule.id || /\s/.test(rule.id)) get('id').setCustomValidity('Введите имя правила без пробелов.');
    if (rule.action === 'custom' && !/^\/\S+(?:\s+\S+)*$/.test(rule.command)) get('command').setCustomValidity('Укажите абсолютный путь к программе и аргументы.');

    if (rule.statuses && !/^[1-9]\d{2}(?:\s*,\s*[1-9]\d{2})*$/.test(rule.statuses)) {
      get('statuses').setCustomValidity('Укажите трёхзначные HTTP-статусы через запятую.');
    }
    if (rule.unique) rule.type = 'cardinality';
    else rule.type = rule.threshold === 1 && rule.window === '1s' ? 'signature' : 'rate';
    if (!/^(?:(?:\d+(?:\.\d+)?|\.\d+)(?:ns|us|µs|ms|s|m|h))+$/.test(rule.window) || !/[1-9]/.test(rule.window)) {
      get('window').setCustomValidity('Укажите положительный интервал, например 10s или 1m30s.');
    }
    if (!form.checkValidity()) {
      const invalid = Array.from(form.elements).find(element => !element.validity?.valid);
      const feedback = get('error');
      feedback.textContent = invalid?.validationMessage || 'Проверьте заполнение полей правила.';
      feedback.hidden = false;
      invalid?.focus();
      return;
    }
    save.disabled = true;
    const saved = await commit(original, rule);
    save.disabled = false;
    if (!saved) return;
    returnFocus = rule.id;
    modal.hide();
    // Keep the modal state deterministic when a save finishes during the
    // Bootstrap transition (the table is re-rendered by commit()).
    const element = get('modal');
    element.classList.remove('show');
    element.setAttribute('aria-hidden', 'true');
    element.style.display = 'none';
  });
  get('modal').addEventListener('shown.bs.modal', () => (editable ? get('id') : get('modal')).focus());
  get('modal').addEventListener('hidden.bs.modal', () => {
    const name = Array.from(get('list').querySelectorAll('[data-rule-id]')).find(button => button.dataset.ruleId === returnFocus);
    (name ?? get('add')).focus();
  });
  document.addEventListener('logban-session', event => {
    editable = event.detail.role === 'admin';
    render();
    checkYAMLAvailability();
  });
  document.addEventListener('logban-actions', () => {
    updateActionOptions(get('action').value);
    render();
  });
  window.logbanRuleNames = () => rules.map(rule => rule.id);
  updateActionOptions();
  document.addEventListener('logban-config', refresh);
  refresh();
  loadHistoryStatus();
}
