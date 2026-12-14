"""Nginx fixture used only by the KVM guest after the virtualization check."""
import http.client
import json
from pathlib import Path
import re
import shutil
import subprocess
import time


def run(cmd, timeout=30):
    proc = subprocess.run(cmd, shell=True, text=True, stdout=subprocess.PIPE,
                          stderr=subprocess.PIPE, timeout=timeout)
    if proc.returncode:
        raise RuntimeError(cmd + ': ' + (proc.stdout+proc.stderr)[-450:])
    return proc.stdout


def prepare(settings, monitoring=None):
    manager = next(name for name in settings['packages'] if shutil.which(name))
    try:
        run(settings['packages'][manager], timeout=settings['timeout'])
    except RuntimeError as err:
        # A stale security mirror can advertise a missing build. Only use
        # the configured signed base suite in a disposable guest on HTTP 404.
        if not settings.get('fallback') or '404' not in str(err):
            raise
        run(settings['fallback'], timeout=settings['timeout'])
    # Keep the distribution's PID, user and systemd integration. Explicit logs
    # per vhost avoid differing vendor defaults and a collision with web :8080.
    root = Path('/var/log/nginx')
    root.mkdir(exist_ok=True)
    config = Path('/etc/nginx/nginx.conf')
    original = config.read_text()
    match = re.search(r'(?m)^\s*http\s*\{', original)
    if not match:
        raise RuntimeError('No HTTP context in packaged nginx.conf')
    # RHEL packages already send the default vhost to access.log in "main"
    # format. Reuse that format, otherwise discovery rejects the mixed stream.
    existing = re.search(r'(?m)^\s*access_log\s+/var/log/nginx/access\.log\s+(\w+)\s*;', original)
    offset = match.end()
    if existing and existing[1] != 'combined':
        definition = re.search(r'(?m)^\s*log_format\s+' + existing[1] + r'\s+[^;]+;', original)
        if definition:
            offset = definition.end()
            settings['sites'][0]['format'] = existing[1]
    sites = ['''log_format lb_site '$remote_addr [$time_local] "$request" $status $body_bytes_sent';''']
    forbidden = 'location = %s { return 403; }' % monitoring['forbidden'] if monitoring else ''
    for site in settings['sites']:
        sites.append(f"""server {{
            listen 127.0.0.1:80;
            server_name {site['domain']};
            access_log {root}/{site['access']} {site['format']};
            error_log {root}/error.log;
            location = / {{ return 200 "{site['domain']}"; }}
            {forbidden}
            location / {{ root /usr/share/nginx/html; }}
        }}""")
    config.write_text(original[:offset] + '\n' + '\n'.join(sites) + '\n' + original[offset:])
    # Let the packaged unit create its own PID and log files under its service identity.
    try:
        run('systemctl restart nginx')
    except RuntimeError as err:
        raise RuntimeError(run('journalctl -b -u nginx --no-pager -o cat | tail -15; tail -4 /var/log/nginx/error.log || true')) from err
    for site in settings['sites']:
        conn = http.client.HTTPConnection('127.0.0.1', 80, timeout=5)
        # Type=simple can return before the worker binds its socket.
        deadline = time.monotonic() + 10
        while True:
            try:
                conn.connect()
                break
            except ConnectionRefusedError:
                if time.monotonic() >= deadline:
                    raise RuntimeError(run('journalctl -b -u nginx --no-pager -o cat | tail -15; systemctl cat nginx | grep ExecStart || true'))
                time.sleep(.25)
        conn.request('GET', '/', headers={'Host':site['domain']})
        if conn.getresponse().read().decode() != site['domain']:
            raise RuntimeError('Wrong virtual host')
        conn.close()
        # The HTTP response can reach the client before Nginx writes its log.
        deadline = time.monotonic()+5
        while not (root/site['access']).stat().st_size:
            if time.monotonic() >= deadline:
                raise RuntimeError('Empty access log: '+site['access'])
            time.sleep(.05)


def verify(settings, doc, api, expected_action):
    inventory = json.loads(run('python3 /opt/test/scripts/discover-nginx-domains.py --with-logs'))
    expected = {'/var/log/nginx/error.log':'nginx_error'}
    for site in settings['sites']:
        path = '/var/log/nginx/' + site['access']
        if set(inventory['domains'].get(site['domain'], [])) != {path, '/var/log/nginx/error.log'}:
            raise RuntimeError('Unexpected domain inventory: '+str(inventory['domains'])[:350])
        expected[path] = 'nginx_' + ('combined' if site['format']=='combined' else 'custom')
    sources = doc['log_sources']
    panel = api('config')['config']
    visible = {s['id']:s['format'] for s in panel['sources']}
    rules = doc['engine']['rules']
    if doc['block_mode'] != 'dry_run' or not all(r['enabled'] and r['action']==expected_action for r in rules):
        raise RuntimeError('Unexpected rule mode')
    pid = int(run('systemctl show -p MainPID --value logban'))
    opened = run(f'readlink /proc/{pid}/fd/*').splitlines()
    for path, fmt in expected.items():
        # Check the daemon's actual open files. A separate runuser process
        # can inherit a different SELinux context from cloud-init.
        if path not in opened:
            raise RuntimeError('Not open: '+path+' '+str(visible)+' '+run(
                'ls -ldZ /var/log /var/log/nginx; getfacl /var/log/nginx; journalctl -b -u logban -o cat | tail -5')[:650])
        ids = [key for key, s in sources.items() if s.get('path')==path and s['format']==fmt]
        if len(ids)!=1 or visible.get(ids[0])!=fmt:
            raise RuntimeError('Missing source '+path+' '+str(visible))
        if path.endswith('/second.log') and 'lb_site' not in sources[ids[0]].get('log_format',''):
            raise RuntimeError('Missing custom format')
        # After the reboot the recovery scenario also has a user rule.
        if len([r for r in rules if r['log_source']==ids[0] and r['id']!='recovery'])!=1:
            raise RuntimeError('Incorrect rule count for '+path)
    if len(panel['rules'])!=len(rules):
        raise RuntimeError('Panel rule count mismatch')
    run('systemctl is-active --quiet nginx')


def monitor(settings, test, doc, api, result):
    import sqlite3
    from collections import Counter

    sources = {s.get('path'):key for key, s in doc['log_sources'].items()}
    error = sources['/var/log/nginx/error.log']
    rules, expected, domains = [], [], {}
    clients = []
    # The stock home-burst rule covers HTTP 200. Add observation rules via
    # the panel for status-specific events and the common Nginx error stream.
    def observe(source, path, status):
        key = 'probe-%s-%d' % (source, status)
        rules.append(dict(id=key, enabled=True, type='rate', log_source=source,
                          path_regex='^'+re.escape(path)+'$', statuses=[status],
                          window='60s', threshold=1, group_by='ip', ignore_ips=[], action='dry_run'))
        return key

    error_rule = observe(error, '/nginx/error', 500)
    for index, site in enumerate(settings['sites'], 2):
        ip = '127.0.0.'+str(index)
        domains[ip] = site['domain']
        source = sources['/var/log/nginx/'+site['access']]
        home = next(r for r in doc['engine']['rules'] if r['log_source']==source)
        if home['threshold'] != test['burst']:
            raise RuntimeError('Unexpected home rule threshold')
        clients.append((ip,site))
        expected.append((source,home['id'],ip,'/',200,test['burst']))
        for path, code in [(test['forbidden'],403),(test['missing'],404)]:
            expected.append((source,observe(source,path,code),ip,path,code,1))
        # Nginx reports the missing file in error.log. The error parser
        # normalizes generic errors to 500 independently of the HTTP status.
        expected.append((error,error_rule,ip,'/nginx/error',500,1))

    panel = api('config')['config']
    api('config/rules',dict(revision=panel['revision'],add_rules=rules))
    time.sleep(6)
    start = int(time.time())-5
    for ip,site in clients:
        requests = [('/',200)]*test['burst'] + [(test['forbidden'],403),(test['missing'],404)]
        for path, code in requests:
            conn = http.client.HTTPConnection('127.0.0.1',80,timeout=5,source_address=(ip,0))
            conn.request('GET',path,headers={'Host':site['domain']})
            response = conn.getresponse()
            body = response.read()
            conn.close()
            if response.status!=code or (code==200 and body.decode()!=site['domain']):
                raise RuntimeError('Unexpected response %s %s %d' % (ip,path,response.status))

    # Wait for the database writer, then flush pending samples before checking
    # multiplicities. Comparing sets would hide a duplicated event.
    db = sqlite3.connect(Path(doc['database_path']).as_uri()+'?mode=ro', uri=True)
    deadline = time.monotonic()+test['timeout']
    while db.execute('SELECT count(*) FROM detections').fetchone()[0]<len(expected) and time.monotonic()<deadline:
        time.sleep(.5)
    rows = db.execute('SELECT id,log_source,rule_id,trigger_ip,path,status,request_count,dry_run,raw_event FROM detections').fetchall()
    db.close()
    actual = Counter(row[1:7] for row in rows)
    if actual != Counter(expected):
        raise RuntimeError('Missing %s extra %s' % (Counter(expected)-actual,actual-Counter(expected)))
    for row in rows:
        if not row[7] or (row[1]==error and domains[row[3]] not in row[8]):
            raise RuntimeError('Wrong mode or domain for '+row[2])
    def compare(page):
        fields = ['id','source_id','rule','ip','path','status','count']
        if Counter(tuple(d[k] for k in fields) for d in page['detections']) != Counter(row[:7] for row in rows):
            raise RuntimeError('Dashboard detections differ from SQLite')

    # Live monitoring must work without flushing or restarting the service.
    query = 'dashboard/detections?from=%d&to=%d' % (start,int(time.time())+1)
    compare(api(query))
    result['live'] = 200
    run('systemctl restart logban')
    # Preserve the first failure independently of eventual readiness.
    then = time.monotonic()
    deadline = time.monotonic()+test['timeout']
    while True:
        try:
            page = api(query)
            result.setdefault('first',200)
            result['ready_ms'] = round((time.monotonic()-then)*1000)
            break
        except RuntimeError as err:
            if ' 503 ' not in str(err) or time.monotonic() >= deadline:
                raise
            result.setdefault('first',503)
            time.sleep(.5)
    compare(page)
    if result['ready_ms']>test['timeout']*1000:
        raise RuntimeError('Dashboard readiness deadline exceeded')


def recovery(cfg, rebooted):
    import sqlite3
    settings = cfg['nginx']
    site = settings['sites'][0]
    log = Path('/var/log/nginx')/site['access']
    config = Path('/etc/logban/config.json')
    doc = json.loads(config.read_text())
    source = next(k for k,v in doc['log_sources'].items() if v.get('path')==str(log))
    if not rebooted:
        doc['engine']['rules'].append(dict(id='recovery',log_source=source,enabled=True,
            action='dry_run',type='rate',path_regex='^/recover/',group_by='ip',window='60s',threshold=1))
        config.write_text(json.dumps(doc))
        run('systemctl enable nginx && systemctl restart logban')
        time.sleep(3)
    db = sqlite3.connect(Path(doc['database_path']).as_uri()+'?mode=ro', uri=True)

    def history():
        return list(db.execute("SELECT id,path FROM detections WHERE rule_id='recovery' ORDER BY id"))

    def probe(name):
        before = history()
        conn = http.client.HTTPConnection('127.0.0.1',80,timeout=5)
        path = '/recover/'+name
        conn.request('GET',path,headers={'Host':site['domain']})
        response = conn.getresponse()
        response.read()
        conn.close()
        if response.status != 404:
            raise RuntimeError('Expected missing probe file')
        deadline = time.monotonic()+cfg['recovery_timeout']
        while history()==before and time.monotonic()<deadline:
            time.sleep(.25)
        after = history()
        if after[:-1]!=before or not after or after[-1][1]!=path:
            raise RuntimeError('Recovery failed: '+name+' '+str(after))

    if rebooted:
        if [list(r) for r in history()]!=cfg['saved_history']:
            raise RuntimeError('History changed on boot')
        probe('boot')
    else:
        probe('initial')
        log.rename(log.with_suffix('.log.1'))
        run('nginx -s reopen')
        time.sleep(2)
        probe('rotated')
        # Allow the reader to see size zero before the next write.
        log.write_bytes(b'')
        time.sleep(2)
        probe('truncated')
        log.unlink()
        time.sleep(2)
        run('nginx -s reopen')
        time.sleep(2)
        probe('recreated')
        run('systemctl restart nginx')
        time.sleep(2)
        probe('nginx')
        before, original = history(), config.read_bytes()
        run(cfg['command']+' </dev/null',timeout=cfg['install_timeout'])
        time.sleep(4)
        if config.read_bytes()!=original or history()!=before:
            raise RuntimeError('Reinstall changed configuration or history')
        probe('reinstall')
        cfg['saved_history']=history()
    db.close()


def firewall(cfg):
    """The client has only a point-to-point link to this disposable guest."""
    import sqlite3
    opt = cfg['firewall']
    settings = cfg['nginx']
    site = settings['sites'][0]
    server, auto, manual, trusted = opt['addresses']
    conf = Path('/etc/logban/config.json')
    doc = json.loads(conf.read_text())
    source = next(k for k,v in doc['log_sources'].items() if v.get('path')=='/var/log/nginx/'+site['access'])
    db = sqlite3.connect(Path(doc['database_path']).as_uri()+'?mode=ro', uri=True)
    # No default route, forwarding, host bridge or host firewall changes.
    # Let systemd create an isolated network with no mount operations
    # required in the cloud-init process. Only enter its network namespace.
    run('systemd-run --unit=lbclient --property=PrivateNetwork=yes /bin/sleep 600')
    # The transient unit can be reported active before unshare completes.
    deadline=time.monotonic()+10
    while True:
        pid = int(run('systemctl show -p MainPID --value lbclient'))
        if pid>1 and Path('/proc/%d/ns/net'%pid).stat().st_ino!=Path('/proc/self/ns/net').stat().st_ino:
            break
        if time.monotonic()>=deadline:
            raise RuntimeError('Client network not isolated: '+run('journalctl -b -u lbclient -o cat | tail -6'))
        time.sleep(.2)
    client = ['nsenter','-t',str(pid),'-n','--']
    run(f"""set -e
ip link add lbserver type veth peer name lbpeer
ip link set lbpeer netns {pid}
ip addr add {server}/28 dev lbserver
ip link set lbserver up""")
    subprocess.run(client+['ip','link','set','lbpeer','up'],check=True)
    for addr in [auto, manual, trusted]:
        subprocess.run(client+['ip','addr','add',addr+'/28','dev','lbpeer'],check=True)
    nginx = Path('/etc/nginx/nginx.conf')
    nginx.write_text(nginx.read_text().replace('listen 127.0.0.1:80;',
        f'listen 127.0.0.1:80; listen {server}:80; listen {server}:443;'))
    run('systemctl restart nginx')
    time.sleep(2)

    def connected(addr, port=80, path='/control'):
        # Both endpoints serve plain HTTP. 443 is an independent port control.
        proc = subprocess.run(client+['curl','--noproxy','*',
            '--interface',addr,'--connect-timeout','1','--max-time','2','-s',
            '-H','Host: '+site['domain'], '-o','/dev/null','-w','%{http_code}',
            f'http://{server}:{port}{path}'],capture_output=True,timeout=5)
        if proc.returncode in (7,28):
            return False
        if proc.returncode or proc.stdout not in (b'404',b'200'):
            raise RuntimeError('Client failure: '+str((proc.returncode,proc.stdout)))
        return True

    def active(addr):
        # Expired leases remain until cleanup. Match the panel's live query.
        return db.execute('SELECT count(*) FROM active_blocks WHERE ip=? AND expires_at_unix_ms>?',
                          (addr,int(time.time()*1000))).fetchone()[0]

    def wait_block(addr, value, limit):
        deadline = time.monotonic()+limit
        while time.monotonic()<deadline:
            if active(addr)==value and connected(addr)!=bool(value):
                return
            time.sleep(.25)
        if active(addr)!=value or connected(addr)==bool(value):
            raise RuntimeError(f'{backend}: expected blocked={value} for {addr}')

    for addr in (auto,manual,trusted):
        if not connected(addr) or not connected(addr,443):
            raise RuntimeError('Baseline connectivity failed '+addr+' '+run('ss -lnt; ip -br addr; systemctl is-active firewalld || true')[:600])
    doc['block_tcp_ports']=[80]
    doc['engine']['ignore_ips']=[trusted]
    if cfg['scenario']=='firewall':
        rule=dict(id='firewall-test',log_source=source,enabled=True,type='rate',
                  path_regex='^/firewall-test$',group_by='ip',window='10s',threshold=1)
        doc['engine']['rules'].append(rule)
        backends=opt['backends']
        trigger='/firewall-test'
    else:
        # Exercise the generated action, pattern and threshold without replacing them.
        rule=next(r for r in doc['engine']['rules'] if r['log_source']==source)
        backends=[rule['action']]
        trigger='/'
    def burst(addr):
        return all(connected(addr,80,trigger) for _ in range(rule['threshold']))
    for backend in backends:
        if cfg['scenario']=='firewall':
            rule['action']=backend
        rule['block_duration']=str(opt['duration'])+'s'
        conf.write_text(json.dumps(doc))
        run('systemctl restart logban')
        time.sleep(3)
        if run('systemctl is-active logban || true').strip()!='active':
            raise RuntimeError(backend+' '+run('journalctl -b -u logban -o cat --no-pager |tail -8'))
        if not burst(trusted) or not burst(auto):
            raise RuntimeError(backend+' trigger failed')
        wait_block(auto,1,6)
        if active(trusted) or not connected(trusted):
            raise RuntimeError(backend+' whitelist failed')
        if not connected(auto,443):
            raise RuntimeError(backend+' control port 443 blocked')
        wait_block(auto,0,opt['duration']+15)
        if not burst(manual):
            raise RuntimeError(backend+' second trigger failed')
        wait_block(manual,1,6)
        run('runuser -u logban -- /usr/local/bin/logban unblock '+manual)
        wait_block(manual,0,5)
    db.close()
