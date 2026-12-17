function initBlocks(items, manualAction, currentConfig) {
  const list = document.getElementById('block-list');
  const search = document.getElementById('block-search');
  const ruleSelect = document.getElementById('block-rule-filter');
  const status = document.getElementById('block-status');
  const startedHeader = document.getElementById('block-started-header');
  const expiresHeader = document.getElementById('block-expires-header');
  const ipInput = document.getElementById('block-ip');
  const durationSelect = document.getElementById('block-duration');
  const customDuration = document.getElementById('block-duration-custom');
  const submit = document.getElementById('block-submit');
  const formError = document.getElementById('block-form-error');
  const ipError = document.getElementById('block-ip-error');
  const pager = createTablePager(name => document.getElementById('block-' + name), render);
  let ruleOptions = [];
  function parseAddress(text) {
    if (!text.includes(':')) {
      const octets = text.split('.');
      if (octets.length !== 4 || !octets.every(value => /^(0|[1-9]\d{0,2})$/.test(value) && Number(value) <= 255)) return null;
      return {bits:32,value:octets.reduce((value,octet) => value * 256n + BigInt(octet),0n)};
    }
    const halves = text.toLowerCase().split('::');
    if (halves.length > 2) return null;
    const before = halves[0] ? halves[0].split(':') : [];
    const after = halves.length === 2 && halves[1] ? halves[1].split(':') : [];
    if (before.length + after.length > 8) return null;
    const groups = halves.length === 2 ? before.concat(Array(8 - before.length - after.length).fill('0'),after) : before;
    if (groups.length !== 8 || !groups.every(value => /^[0-9a-f]{1,4}$/.test(value))) return null;
    return {bits:128,value:groups.reduce((value,group) => (value << 16n) + BigInt('0x' + group),0n)};
  }
  function containsAddress(entry, text) {
    const [network,prefixText,...extra] = entry.split('/');
    if (extra.length) return false;
    const address = parseAddress(text), base = parseAddress(network);
    if (!address || !base || address.bits !== base.bits) return false;
    const prefix = prefixText === undefined ? address.bits : Number(prefixText);
    if (!Number.isInteger(prefix) || prefix < 0 || prefix > address.bits) return false;
    if (prefix === 0) return true;
    const shift = BigInt(address.bits - prefix);
    return (address.value >> shift) === (base.value >> shift);
  }
  function isWhitelisted(item) {
    const config = currentConfig();
    const rule = (config?.rules || []).find(candidate => candidate.id === item.rule);
    const entries = [...(config?.ignore_ips || []), ...(rule?.ignore_ips || [])];
    return entries.some(entry => typeof entry === 'string' && containsAddress(entry, item.ip));
  }
  function validIP(text) {
    const ipv6 = text.includes(':');
    if (!ipv6) { const octets=text.split('.'); return octets.length===4 && octets.every(n=>/^(0|[1-9]\d{0,2})$/.test(n)&&Number(n)<=255); }
    if (!/^[\da-f:.]+$/i.test(text)) return false;
    try { new URL('http://[' + text + ']'); return true; } catch { return false; }
  }
  function updateIPValidity() {
    const value = ipInput.value.trim();
    const invalid = Boolean(value) && !validIP(value);
    ipInput.classList.toggle('is-invalid', invalid);
    ipInput.setAttribute('aria-invalid', String(invalid));
    ipError.textContent = invalid ? 'Неверный IP-адрес или CIDR.' : '';
    submit.disabled = !value || invalid;
    return !value || invalid;
  }
  ipInput.addEventListener('input', updateIPValidity);
  updateIPValidity();
  durationSelect.replaceChildren();
  const usesIPSet = manualAction === 'iptables';
  const durations = usesIPSet
    ? [['5 минут','5m'],['1 час','1h'],['1 день','1d'],['7 дней','7d'],['24 дня','24d'],['Своё значение','custom']]
    : [['5 минут','5m'],['1 час','1h'],['1 день','1d'],['7 дней','7d'],['30 дней','30d'],['1 год','365d'],['Своё значение','custom']];
  for (const [label, duration] of durations) {
      const option=document.createElement('option'); option.value=duration; option.textContent=label + (duration !== 'custom' ? ' (' + duration + ')' : ''); durationSelect.append(option);
  }
  durationSelect.addEventListener('change', () => { customDuration.hidden = durationSelect.value !== 'custom'; });
  const browserZone = Intl.DateTimeFormat().resolvedOptions().timeZone || 'UTC';
  function zone() { return localStorage.getItem('logban-timezone') || browserZone; }
  function caption(name = zone(), at = Date.now()) { return window.logbanFormatDateTime(at, name).split(' ').at(-1); }
  const time = seconds => window.logbanFormatDateTime(seconds * 1000, zone());
  const isObservation = action => ['dry_run', 'observe', 'void'].includes(action);
  const isFirewall = action => !isObservation(action) && !['soft_block', 'challenge'].includes(action);
  async function unblock(ip) {
    try {
      await requestAPI('blocks/unblock', 'POST', {ip});
      for (const item of items) if (item.ip === ip && isFirewall(item.action)) item.active = false;
      render();
    } catch(error) { showBackendStatus(error.message); }
  }
  function parseDuration(value) {
    const text = value.trim().toLowerCase();
    const match = /^(?:(\d+(?:\.\d+)?)d)?(?:(\d+(?:\.\d+)?)h)?(?:(\d+(?:\.\d+)?)m)?(?:(\d+(?:\.\d+)?)s)?$/.exec(text);
    const seconds = Number(match?.[1]||0)*86400 + Number(match?.[2]||0)*3600 + Number(match?.[3]||0)*60 + Number(match?.[4]||0);
    if (!match || !match[0].replace(/[dhms]/g, '').trim() || !(seconds > 0)) throw new Error('Укажите срок в формате 15m, 2h30m или 30d');
    if (usesIPSet && seconds > 2147483) throw new Error('ipset поддерживает не более 596ч 31м 23с. Для более долгой блокировки выберите nftables.');
    return seconds * 1000;
  }
  submit.addEventListener('click', async () => {
    formError.hidden = true; submit.disabled = true;
    try {
      const ip = ipInput.value.trim();
      if (!ip) throw new Error('Укажите IP-адрес');
      if (updateIPValidity()) throw new Error('Исправьте IP-адрес');
      const duration = parseDuration(durationSelect.value === 'custom' ? customDuration.value : durationSelect.value);
      const expiresAt = new Date(Date.now() + duration);
      await requestAPI('blocks', 'POST', {ip, rule_id: 'manual', expires_at: expiresAt.toISOString()});
      items.unshift({ip, rule: 'manual', action: 'block', started_at: Math.floor(Date.now()/1000), expires_at: Math.floor(expiresAt.getTime()/1000), origin:'detected', active:true});
      ipInput.value = ''; pager.showRow(0); render();
    } catch(error) { formError.textContent = error.message; formError.hidden = false; }
    finally { submit.disabled = false; }
  });
  function render() {
    const label = caption();
    startedHeader.textContent = 'Дата добавления (' + label + ')';
    expiresHeader.textContent = 'Дата снятия (' + label + ')';
    list.replaceChildren();
    const now = Math.floor(Date.now()/1000);
    const query = search.value.trim().toLowerCase();
    const selectedRule = ruleSelect.value;
    const filtered = items.filter(item =>
      (!selectedRule || item.rule === selectedRule) &&
      (!query || item.ip.toLowerCase().includes(query)));
    const names = [...new Set(items.map(item => item.rule).filter(Boolean))].sort((a, b) => a.localeCompare(b, 'ru'));
    if (names.join('\u0000') !== ruleOptions.join('\u0000')) {
      ruleOptions = names;
      ruleSelect.replaceChildren(new Option('Все правила', ''), ...names.map(name => new Option(name, name)));
      ruleSelect.value = selectedRule;
    }
    for(const item of pager.rows(filtered)) {
      const row = list.insertRow();
      const actionNames = {void:'Наблюдение', challenge:'Проверка CAPTCHA', dry_run:'Наблюдение', nftables:'Блокировка nftables', iptables:'Блокировка iptables', soft_block:'Проверка CAPTCHA', custom:'Своё действие', manual:'Ручная блокировка', external:'Внешний firewall', observe:'Наблюдение', block:'Блокировка (исторический тип не определён)'};
      const action = actionNames[item.action] || item.action;
      // dry_run is a journal entry, never a firewall lease.  Calling it
      // "Снята" suggests that a block was applied and then removed.
      const observation = isObservation(item.action);
      const state = observation ? 'Наблюдение' : (item.active ? 'Активно' : (isWhitelisted(item) ? 'Whitelist' : (item.expires_at <= now ? 'Истекло' : 'Снята')));
      for(const value of [item.ip,item.rule || 'Внешняя блокировка',action,time(item.started_at)])
        row.insertCell().textContent=value;
      row.insertCell().textContent = time(item.expires_at);
      row.insertCell().textContent = state;
      const controls = row.insertCell();
      if (isFirewall(item.action) && item.active) {
        const remove = document.createElement('button');
        remove.type = 'button'; remove.className = 'btn btn-danger btn-sm'; remove.textContent = '×';
        remove.title = 'Снять блокировку'; remove.setAttribute('aria-label', 'Снять блокировку ' + item.ip);
        remove.addEventListener('click', () => unblock(item.ip));
        controls.append(remove);
      }
    }
    if(!list.rows.length) { const cell=list.insertRow().insertCell();cell.colSpan=7;cell.textContent=query || selectedRule ? 'По заданным фильтрам записей нет.' : 'Записей о блокировках и наблюдениях нет.'; }
  }
  status.textContent = 'Журнал срабатываний хранится после истечения срока. Нажмите ×, чтобы снять активную реальную блокировку.';
  search.addEventListener('input', () => { pager.showRow(0); render(); });
  ruleSelect.addEventListener('change', () => { pager.showRow(0); render(); });
  document.addEventListener('logban-timezone', render);
  render();
  return render;
}
