"""Run inside the disposable cloud guest only. Return results via COM2."""
import base64, json, os, platform, pty, re, secrets, select, subprocess, time, traceback
from pathlib import Path

cfg=json.loads(Path('/run/logban-test.json').read_text())
result={"command":cfg["command"], "success":False}
serial=open('/dev/ttyS1','wb',buffering=0)

def send(data):
    serial.write(base64.b64encode(json.dumps(data).encode())+b'\n')

def shell(cmd):
    return subprocess.run(cmd, shell=True, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                          text=True, timeout=30).stdout.strip()

def install():
    # Give the real installer a terminal as a normal sudo-enabled cloud user.
    # Only reply to expected prompts. Never submit registration details.
    password=secrets.token_hex(20).encode()
    answers=[(b'Password (12',password),(b'Confirm password:',password),(b'Email (leave blank',b'')]
    pid,fd=pty.fork()
    if not pid:
        # Use the image's cloud user when available, otherwise run as guest root.
        import pwd, shutil
        users = [u.pw_name for u in pwd.getpwall() if u.pw_uid == 1000 and u.pw_shell.endswith(('sh','bash'))]
        if users and shutil.which('sudo'):
            os.execvp('sudo',['sudo','-Hu',users[0],'bash','-c',cfg['command']])
        os.execvp('bash',['bash','-c',cfg['command']])
    steps=set()
    out=b''
    until=time.monotonic()+cfg["install_timeout"]
    while select.select([fd],[],[],max(0,until-time.monotonic()))[0]:
        try:
            part=os.read(fd,8192)
        except OSError:
            break
        if not part:
            break
        out+=part
        # Only transmit known stage identifiers while the TTY may contain secrets.
        for marker in re.findall(rb"\[[1-7]/7\]",part):
            if marker not in steps:
                send(dict(progress=marker.decode()))
                steps.add(marker)
        if answers and answers[0][0] in out:
            time.sleep(.3)
            os.write(fd,answers.pop(0)[1]+b'\n')
    else:
        result["timeout"]=True
    os.close(fd)
    if result.get("timeout"):
        result["output"]="Installer timeout"
    else:
        result["code"]=os.waitstatus_to_exitcode(os.waitpid(pid,0)[1])
        if result["code"]:
            result["output"]=out.replace(password,b'***')[-600:].decode(errors='replace')
    return password.decode()

try:
    send({"progress":"boot"})
    if shell("systemd-detect-virt") != "kvm" or platform.machine() != "x86_64":
        raise RuntimeError("Only disposable x86_64 KVM guests are supported")
    subprocess.run(['bash','-ec','mkdir -p /opt/test; mount -o ro /dev/vdc /mnt; cp -r /mnt/* /opt/test/; chmod 755 /opt/test/logban'],check=True)
    if cfg.get('empty_install'):
        # Debian's clean image has no auth.log. Stop SSH only in this disposable
        # guest so that discovery finds no service to apply the SSH preset to.
        shell('systemctl stop ssh.socket ssh.service')
    password=install()
    time.sleep(5)
    result["units"]={}
    for unit in ["logban","logban-web","logban-challenge"]:
        state=shell("systemctl show "+unit+" -p UnitFileState -p ActiveState -p NRestarts -p ExecMainStatus")
        result["units"][unit]=dict(line.split('=',1) for line in state.splitlines() if '=' in line)
    result["admin"]=shell("runuser -u logban-web -- /usr/local/bin/logban user list 2>/dev/null | grep -qw admin && echo yes || echo no")
    result["web"]=shell("curl -sL --max-time 5 -o /tmp/web-check -w '%{http_code}' http://127.0.0.1:8080/")
    # The login form is rendered by JS. Check the installed account via the API.
    # Only the response status is retained, no password, session body or cookie.
    import http.client
    result["login"]="no"
    if result["admin"]=="yes" and result["web"]=="200":
        client=http.client.HTTPConnection("127.0.0.1",8080,timeout=5)
        client.request("POST","/api/login",json.dumps(dict(username="admin",password=password)),
                       {"Content-Type":"application/json","Origin":"http://127.0.0.1:8080"})
        response=client.getresponse()
        if response.status==200 and response.getheader("Set-Cookie"):
            result["login"]="yes"
            cookie=response.getheader("Set-Cookie").split(';')[0]
        client.close()
    result["success"]=(result.get("code")==0 and result["admin"]=="yes" and result["web"]=="200"
                       and result["login"]=="yes" and all(u.get("ActiveState")=="active"
                       and u.get("UnitFileState")=="enabled" and u.get("NRestarts")=="0" for u in result["units"].values()))
    if result['success']:
        if cfg.get('empty_install'):
            headers={"Cookie":cookie,"Origin":"http://127.0.0.1:8080","Content-Type":"application/json"}
            def api(path, body=None):
                connection=http.client.HTTPConnection('127.0.0.1',8080,timeout=10)
                connection.request('GET' if body is None else 'PUT','/api/'+path,None if body is None else json.dumps(body),headers)
                reply=connection.getresponse()
                data=json.loads(reply.read())
                connection.close()
                if reply.status!=200:
                    raise RuntimeError(path+' '+str(reply.status)+' '+str(data.get('error',''))[:160])
                return data
            headers['X-CSRF-Token']=api('session')['csrf']
            empty=api('config')['config']
            result['empty_install']=empty['sources']==[] and empty['rules']==[]
            assert result['empty_install']
            shell('systemctl start ssh.service')
            presets=[('failed','failed','60s',5),('invalid','invalid-user','60s',3),('slow','failed','10m',15),('limit','max-attempts','5m',2)]
            new_rules=[dict(id='ssh-'+name+'-journal',enabled=True,type='rate',log_source='journal',path_regex='^/ssh/'+event+'$',window=w,threshold=n,group_by='ip',ignore_ips=[],action='dry_run') for name,event,w,n in presets]
            saved=api('config/rules',dict(revision=empty['revision'],add_sources=[dict(id='journal',path='',format='journald',log_format='')],add_rules=new_rules))
            result['added']=len(saved['config']['rules'])==4
            assert result['added']
            time.sleep(6)
        doc=json.loads(Path('/etc/logban/config.json').read_text())
        result['formats']=[s['format'] for s in doc['log_sources'].values()]
        rules=doc['engine']['rules']
        result['observe']=len(rules)==4 and all(r['enabled'] and r['action']=='dry_run' for r in rules)
        # Test permissions on the running processes, not the installer account.
        journal_gid=shell("getent group systemd-journal | cut -d: -f3")
        def groups(unit):
            pid=shell('systemctl show -p MainPID --value '+unit)
            return shell("grep ^Groups: /proc/"+pid+"/status").split()[1:]
        if not journal_gid or journal_gid not in groups('logban') or journal_gid in groups('logban-web'):
            raise RuntimeError('Unexpected journal permissions')
        if Path('/run/logban-ssh-journal.sock').exists():
            raise RuntimeError('Obsolete helper is active')
        # One local handshake without credentials. Read daemon counters after a graceful restart.
        result['refused']='Permission denied' in shell('ssh -F /dev/null -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o PreferredAuthentications=none -o BatchMode=yes -o ConnectTimeout=4 lb-test-nobody@127.0.0.1 true')
        time.sleep(5)
        result['events']=shell("journalctl -b --no-pager -q -o cat _UID=0 _SYSTEMD_UNIT=ssh.service _SYSTEMD_UNIT=sshd.service _COMM=sshd _COMM=sshd-session _COMM=sshd-auth | grep -ic 'invalid user lb-test-nobody from'")
        shell('systemctl restart logban')
        time.sleep(2)
        stats=shell('journalctl -b -u logban --no-pager -o cat | grep "service stopped" | tail -1')
        result['stats']={k:int(v) for k,v in re.findall(r'\b(lines_read|parsed_requests|parse_failures|matching_requests)=(\d+)',stats)}
        result['restart']=shell('systemctl is-active logban')=='active'
        result['success']=result['restart'] and result['observe'] and result['refused'] and result['formats']==['journald'] and result['stats'].get('parsed_requests')==1 and result['stats'].get('matching_requests')==1 and result['events']=='1'
        if not result['success']:
            raise RuntimeError(f"Unexpected SSH result: {result['formats']} {result['stats']} {result['events']}")
        # Verify a second service selected by an administrator-defined pattern.
        # Verify the running service can accept an empty configuration, then restore it.
        if cfg['check_idle']:
            config=Path('/etc/logban/config.json')
            original=config.read_bytes()
            try:
                source=next(iter(doc['log_sources'].values()))
                source['journal_parsers']=[dict(units=['logban-sample.service'],uid='0',method='APP',status=401,
                    events=[dict(path='/app/denied',pattern='^Denied (?P<ip>[0-9.]+)$')])]
                sample=dict(rules[0],id='sample',path_regex='^/app/denied$')
                rules.append(sample)
                config.write_text(json.dumps(doc))
                shell('systemctl restart logban')
                time.sleep(3)
                # Keep the sending process alive until journald can resolve its unit.
                subprocess.run(['systemd-run','--unit=logban-sample','--wait','/bin/sh','-c',
                                'echo "Denied 192.0.2.1"; sleep 1'],check=True,timeout=15)
                time.sleep(3)
                shell('systemctl stop logban')
                stats=shell('journalctl -b -u logban --no-pager -o cat | grep "service stopped" | tail -1')
                if not re.search(r'\bmatching_requests=1\b',stats):
                    raise RuntimeError('Non-SSH event missing: '+stats[:180])
                shell('systemctl stop ssh.socket ssh.service')
                empty=subprocess.run(['runuser','-u','logban','--','/usr/local/bin/logban','log-sources','--generate-config','--discover-ssh','--allow-empty'],input=b'{"log_sources":{}}',capture_output=True,timeout=15,check=True)
                idle=json.loads(empty.stdout)
                assert idle['log_sources']=={} and idle['engine']['rules']==[]
                config.write_bytes(empty.stdout)
                shell('systemctl restart logban')
                time.sleep(3)
                result['idle']=shell('systemctl is-active logban')=='active' and 'Monitoring paused' in empty.stderr.decode() and shell('systemctl show logban -p NRestarts --value')=='0'
                result['success']=result['success'] and result['idle']
            finally:
                config.write_bytes(original)
                shell('systemctl start ssh.service && systemctl restart logban')
except Exception:
    result["success"]=False
    result["exception"]=traceback.format_exc()
finally:
    send(result)
    serial.close()
