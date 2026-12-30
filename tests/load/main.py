"""Исполнение одного воспроизводимого сценария WAF через системный curl."""
import argparse
import asyncio
import ipaddress
import json
import math
import re
import tempfile
import time
from datetime import datetime, timezone
from html.parser import HTMLParser
from pathlib import Path
from urllib.parse import urlsplit

import yaml

ROOT = Path(__file__).resolve().parent
NETWORKS = [ipaddress.ip_network(net) for net in
            ('127.0.0.0/8', '10.0.0.0/8', '172.16.0.0/12', '192.168.0.0/16')]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('case', nargs='?')
    parser.add_argument('--config', type=Path, default=ROOT / 'config.yaml')
    parser.add_argument('--list', action='store_true')
    parser.add_argument('--check', action='store_true', help='проверить план без запросов')
    args = parser.parse_args()
    cases = {}
    for path in sorted((ROOT / 'scenarios').glob('*.yaml')):
        for name, plan in read_yaml(path).items():
            if name in cases or not re.fullmatch('[a-z0-9_]+', name):
                raise ValueError(f'Некорректное или повторное имя {name}')
            cases[name] = (path, plan)
    if args.list:
        for name, (path, _) in cases.items():
            print(path.stem, name)
        return
    if args.case not in cases:
        parser.error('Выберите один сценарий из --list')
    path, plan = cases[args.case]
    cfg = read_yaml(args.config)
    check_url(cfg['target'])
    check_timeout(cfg['timeout'])
    count = validate(plan, cfg)
    print(f'{args.case}: {count} запросов')
    if args.check:
        return
    folder = ROOT / 'reports' / (datetime.now().strftime('%Y%m%d_%H%M%S_%f_') + args.case)
    folder.mkdir(parents=True)
    # Сохраняем комментарии к тесту, исключаем локальные настройки прокси.
    (folder / 'scenario.yaml').write_bytes(path.read_bytes())
    print(folder, flush=True)
    with (folder / 'requests.jsonl').open('w', encoding='utf8') as log:
        runner = Runner(cfg, folder, log)
        try:
            asyncio.run(runner.run(plan))
        finally:
            runner.summary(args.case, count)


def read_yaml(path):
    return yaml.safe_load(path.read_text(encoding='utf8'))


def check_url(url):
    # Фиксированный адрес стенда без DNS, авторизации, редиректов и публичных целей.
    if not isinstance(url, str) or not re.fullmatch(r'https?://[0-9.]+(:[0-9]+)?', url):
        raise ValueError('Ожидается http(s)://IPv4[:порт] в тестовой сети')
    parts = urlsplit(url)
    if parts.port == 0 or not any(ipaddress.ip_address(parts.hostname) in net for net in NETWORKS):
        raise ValueError('Адрес вне тестовой сети')


def check_timeout(value):
    if type(value) not in (int, float) or not math.isfinite(value) or not 0 < value <= 120:
        raise ValueError('timeout должен быть в диапазоне (0, 120] секунд')


def seconds(value):
    match = re.fullmatch(r'([0-9]+)(ms|s|m)', str(value))
    if not match:
        raise ValueError(f'Неверная пауза {value}')
    return int(match[1]) * {'ms': .001, 's': 1, 'm': 60}[match[2]]


def validate(step, cfg, active=None):
    # Проверяем весь сценарий до первого запроса, включая вложенные ветки.
    if not isinstance(step, dict) or len(step) != 1:
        raise ValueError(f'Ожидается одна операция: {step}')
    op, value = next(iter(step.items()))
    if op in ('sequence', 'parallel'):
        if not isinstance(value, list) or not value:
            raise ValueError(f'Пустая операция {op}')
        count = sum(validate(child, cfg, op if op == 'parallel' else active) for child in value)
        if count > 100:
            raise ValueError('Максимум 100 запросов за сценарий')
        return count
    if op == 'sleep':
        seconds(value)
        return 0
    if op == 'pause' and not active and isinstance(value, str):
        return 0
    if op != 'request' or not isinstance(value, dict) or set(value) - {'client','path','ua','count','timeout'}:
        raise ValueError(f'Неверная операция {step}')
    count = value.get('count', 1)
    if type(count) != int or not 1 <= count <= 32:
        raise ValueError('count от 1 до 32')
    proxy = cfg['clients'][value['client']]
    if proxy is None:
        raise ValueError(f"Назначьте прокси для клиента {value['client']}")
    if proxy != 'direct':
        check_url(proxy)
    path = value['path']
    if not re.fullmatch(r'/[a-zA-Z0-9_./?=&%-]*', path) or path.startswith('//'):
        raise ValueError(f'Некорректный путь {path}')
    expected = cfg['h1'][urlsplit(path).path]
    agent = cfg['agents'][value['ua']]
    if not isinstance(expected, str) or not expected.strip() or not isinstance(agent, str):
        raise ValueError('Проверьте h1 и agents')
    check_timeout(value.get('timeout', cfg['timeout']))
    return count


class Runner:
    def __init__(self, cfg, folder, log):
        self.cfg, self.folder, self.log = cfg, folder, log
        self.start = time.monotonic()
        self.rows = []
        self.serial = 0

    def elapsed(self):
        return round((time.monotonic() - self.start) * 1000, 2)

    async def run(self, step):
        op, value = next(iter(step.items()))
        if op == 'sequence':
            for child in value:
                await self.run(child)
        elif op == 'parallel':
            await asyncio.gather(*(self.run(child) for child in value))
        elif op == 'sleep':
            await asyncio.sleep(seconds(value))
        elif op == 'pause':
            input(value + ' [Enter] ')
        else:
            # count задаёт одновременные запросы даже внутри последовательности.
            await asyncio.gather(*(self.send(value) for _ in range(value.get('count', 1))))

    async def send(self, req):
        self.serial += 1
        number = self.serial
        request_id = f'{self.folder.name}-{number}'
        proxy = self.cfg['clients'][req['client']]
        path = req['path']
        expected = normalize(self.cfg['h1'][urlsplit(path).path])
        # Не наследуем .curlrc и прокси окружения. Каждый процесс = один GET.
        cmd = ['curl', '-q', '-sS', '--globoff', '--noproxy', '',
               '--proxy', '' if proxy == 'direct' else proxy,
               '--max-time', str(req.get('timeout', self.cfg['timeout'])),
               '--max-filesize', '4194304', '-A', self.cfg['agents'][req['ua']],
               '-H', 'X-Test-Id: ' + request_id, '-w', '%{json}', self.cfg['target'] + path]
        with tempfile.TemporaryDirectory() as tmp:
            body, headers = Path(tmp) / 'body', Path(tmp) / 'headers'
            started = self.elapsed()
            utc = datetime.now(timezone.utc).isoformat()
            process = await asyncio.create_subprocess_exec(
                *cmd, '-o', str(body), '-D', str(headers),
                stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE)
            try:
                out, err = await process.communicate()
            except asyncio.CancelledError:
                if process.returncode is None:
                    process.kill()
                    await process.wait()
                raise
            finished = self.elapsed()
            meta = json.loads(out or b'{}')
            code = meta.get('http_code', 0)
            h1 = None
            if code == 200 and body.exists():
                parser = Heading()
                parser.feed(body.read_text(encoding='utf8', errors='replace'))
                h1 = normalize(''.join(parser.parts)) or None
            raw = headers.read_text(encoding='latin1') if headers.exists() else ''
            retry = re.findall(r'(?im)^retry-after:[ \t]*(.*)$', raw)
            row = dict(id=number, request_id=request_id, utc=utc, client=req['client'],
                       ua=req['ua'], path=path, started_ms=started, finished_ms=finished,
                       duration_ms=round(finished-started, 2),
                       connect_ms=round(meta.get('time_connect', 0)*1000, 2),
                       ttfb_ms=round(meta.get('time_starttransfer', 0)*1000, 2),
                       http_code=code, curl_code=process.returncode,
                       retry_after=retry[-1].strip() if retry else None,
                       expected_h1=expected, h1=h1, h1_match=h1 == expected if code == 200 else None,
                       error=err.decode(errors='replace').strip() or None)
            self.rows.append(row)
            print(json.dumps(row, ensure_ascii=False), file=self.log, flush=True)

    def summary(self, name, count):
        lines = [f'{name} {self.cfg["target"]} {len(self.rows)}/{count}',
                 ' ID CLIENT UA     START   FINISH     TTFB HTTP CURL H1   PATH']
        for r in sorted(self.rows, key=lambda row: row['id']):
            match = {True: 'OK', False: 'FAIL', None: '-'}[r['h1_match']]
            lines.append('{id:3} {client:6} {ua:3} {started_ms:9.2f} {finished_ms:9.2f} '
                         '{ttfb_ms:8.2f} {http_code:4} {curl_code:4} '.format(**r)
                         + f"{match:4} {r['path']}")
        report = '\n'.join(lines) + '\n'
        (self.folder / 'summary.txt').write_text(report, encoding='utf8')
        print(report)


def normalize(text):
    return ' '.join(text.split())


class Heading(HTMLParser):
    def __init__(self):
        super().__init__()
        self.parts = []
        self.inside = self.done = False

    def handle_starttag(self, tag, attrs):
        if tag == 'h1' and not self.done:
            self.inside = True

    def handle_endtag(self, tag):
        if tag == 'h1' and self.inside:
            self.inside, self.done = False, True

    def handle_data(self, data):
        if self.inside:
            self.parts.append(data)


if __name__ == '__main__':
    try:
        main()
    except (ValueError, KeyError, OSError, yaml.YAMLError, EOFError) as error:
        raise SystemExit(f'Ошибка: {error}')
