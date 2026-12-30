"""Локальная проверка исполнителя. Реальный WAF и внешний доступ не нужны."""
import asyncio
import io
import json
import tempfile
import threading
import time
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from main import ROOT, Runner, read_yaml, validate


class Stub(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def do_GET(self):
        with self.server.guard:
            self.server.ids.append(self.headers['X-Test-Id'])
        if self.path == '/slow':
            time.sleep(.4)
            return
        if self.path == '/busy':
            self.send_response(429)
            self.send_header('Retry-After', '60')
        else:
            self.send_response(200)
        self.end_headers()
        self.wfile.write('<H1>  Главная <span> &amp; тест </span></H1>'.encode())


class TestRunner(unittest.TestCase):
    def setUp(self):
        self.cfg = read_yaml(ROOT / 'config.yaml')

    def test_plans(self):
        self.cfg['clients']['B'] = 'http://127.0.0.1:3128'
        cases = []
        for path in (ROOT / 'scenarios').glob('*.yaml'):
            for name, plan in read_yaml(path).items():
                with self.subTest(case=name):
                    self.assertGreater(validate(plan, self.cfg), 0)
                    cases.append(name)
        self.assertEqual(len(set(cases)), 38)

    def test_missing_client(self):
        with self.assertRaises(ValueError):
            validate({'request': dict(client='B', path='/', ua='BRO')}, self.cfg)

    def test_curl(self):
        with ThreadingHTTPServer(('127.0.0.1', 0), Stub) as server, tempfile.TemporaryDirectory() as tmp:
            server.ids = []
            server.guard = threading.Lock()
            thread = threading.Thread(target=server.serve_forever, daemon=True)
            thread.start()
            self.cfg['target'] = f'http://127.0.0.1:{server.server_port}'
            self.cfg['clients']['B'] = self.cfg['target']
            self.cfg['h1'].update({'/': 'Главная & тест', '/busy': 'x', '/slow': 'x'})
            log = io.StringIO()
            runner = Runner(self.cfg, Path(tmp), log)
            plan = {'sequence': [
                {'parallel': [
                    {'request': dict(client='A', path='/?test=1', ua='BRO', count=2)},
                    {'request': dict(client='A', path='/slow', ua='BOT', timeout=.2)}]},
                {'sleep': '20ms'},
                {'request': dict(client='A', path='/busy', ua='BSE')},
                {'request': dict(client='B', path='/page', ua='BAI')}]}
            try:
                validate(plan, self.cfg)
                asyncio.run(runner.run(plan))
            finally:
                server.shutdown()
                thread.join()
            rows = sorted(map(json.loads, log.getvalue().splitlines()), key=lambda r: r['id'])
            self.assertEqual(len(rows), 5)
            self.assertCountEqual(server.ids, [r['request_id'] for r in rows])
            self.assertEqual([r['h1_match'] for r in rows], [True, True, None, None, False])
            self.assertEqual(rows[2]['curl_code'], 28)
            self.assertGreaterEqual(rows[3]['started_ms'] - rows[2]['finished_ms'], 18)
            self.assertEqual((rows[3]['http_code'], rows[3]['retry_after']), (429, '60'))


if __name__ == '__main__':
    unittest.main()
