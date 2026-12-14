"""Run inside the disposable cloud guest only. Return results via COM2."""
import base64, json, os, platform, pty, re, secrets, select, subprocess, time, traceback
from pathlib import Path

state=Path('/root/check-boot')
rebooted=state.exists()
cfg=json.loads((state if rebooted else Path('/run/logban-test.json')).read_text())
result={"command":cfg["command"], "success":False}
serial=open('/dev/ttyS1','wb',buffering=0)

def send(data):
    serial.write(base64.b64encode(json.dumps(data).encode())+b'\n')

def shell(cmd):
    return subprocess.run(cmd, shell=True, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                          text=True, timeout=30).stdout.strip()

def install(upgrade=False):
    # Give the real installer a terminal as a normal sudo-enabled cloud user.
    # Only reply to expected prompts. Never submit registration details.
    password=secrets.token_hex(20).encode()
    answers=[(b'Password (12',password),(b'Confirm password:',password),(b'Email (leave blank',b'')]
    # Existing admins are preserved. An upgrade only asks about registration.
    if upgrade:
        answers=answers[-1:]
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
        result["output"]="Installer timeout, last stage: "+str(sorted(steps)[-1:] or "prerequisites")+" processes: "+shell("ps -o comm= --ppid "+str(pid))
    else:
        result["code"]=os.waitstatus_to_exitcode(os.waitpid(pid,0)[1])
        if result["code"]:
            result["output"]=out.replace(password,b'***')[-600:].decode(errors='replace')
    if '--setup-captcha-nginx' in cfg['command'] and b'WARNING: Experimental CAPTCHA' not in out:
        raise RuntimeError('Missing experimental Nginx warning')
    return password.decode()

try:
    send({"progress":"boot"})
    if shell("systemd-detect-virt") != "kvm" or platform.machine() != "x86_64":
        raise RuntimeError("Only disposable x86_64 KVM guests are supported")
    boot=Path('/proc/sys/kernel/random/boot_id').read_text().strip()
    if rebooted:
        if boot == cfg['boot'] or Path('/etc/logban/config.json').read_text()!=cfg['config']:
            raise RuntimeError('Boot ID unchanged or configuration lost')
        password=cfg['password']
        result.update(code=0,reboot=True)
    else:
        subprocess.run(['bash','-ec','mkdir -p /opt/test; mount -o ro /dev/vdc /mnt; cp -r /mnt/* /opt/test/; chmod 755 /opt/test/logban'],check=True)
        if cfg['empty_install']:
            # Isolate both journal discovery and the two syslog fallback paths
            # only inside this separate disposable VM. Unit names vary by distro.
            # syslog.socket can reactivate rsyslog during sudo authentication.
            shell('systemctl mask --runtime --now syslog.socket rsyslog.service syslog-ng.service')
            for unit in ('ssh.socket','sshd.socket','ssh.service','sshd.service','rsyslog.service','syslog-ng.service'):
                shell('systemctl stop '+unit)
            if shell('systemctl is-active --quiet ssh.socket sshd.socket ssh.service sshd.service && echo active')=='active':
                raise RuntimeError('SSH still active')
            for name in ('auth.log','secure'):
                path=Path('/var/log')/name
                if path.exists():
                    path.rename(path.with_suffix('.fixture'))
        if cfg.get('nginx'):
            import nginx_guest
            nginx_guest.prepare(cfg['nginx'],cfg.get('monitoring'))
        if cfg['scenario']=='ipset-only':
            nginx_guest.run(cfg['firewall']['ipset_fixture'], timeout=240)
            nginx_guest.run('! command -v nft && ipset list -n && iptables -S INPUT && ip6tables -S INPUT')
        if cfg.get('captcha_upgrade'):
            cli=['bash','/opt/test/scripts/install.sh']
            help_text=subprocess.check_output(cli+['--help'],text=True,timeout=5)
            maintenance=subprocess.check_output(cli+['--help-maintenance'],text=True,timeout=5)
            if '--with-web' not in help_text or '--remove-captcha' in help_text or '--remove-captcha' not in maintenance:
                raise RuntimeError('Unexpected installation or maintenance help')
            for invalid in (['--firewall','invalid'],['--firewall'],['--remove-captcha']):
                proc=subprocess.run(cli+invalid, capture_output=True, timeout=5)
                if proc.returncode==0 or b'ERROR' not in proc.stderr:
                    raise RuntimeError('Accepted invalid arguments: '+str(invalid))
        password=install()
    time.sleep(5)
    result["units"]={}
    checker=Path('/etc/systemd/system/logban-challenge.service')
    keys=Path('/etc/logban-challenge/keys.json')
    dropin=Path('/etc/systemd/system/logban.service.d/soft-block.conf')
    if any(p.exists() for p in (checker,keys,dropin)) or shell('systemctl show -p LoadState --value logban-challenge')!='not-found':
        raise RuntimeError('Unexpected CAPTCHA installation with --with-web')
    for unit in ["logban","logban-web"]:
        unit_state=shell("systemctl show "+unit+" -p UnitFileState -p ActiveState -p NRestarts -p ExecMainStatus")
        result["units"][unit]=dict(line.split('=',1) for line in unit_state.splitlines() if '=' in line)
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
    if not result['success'] and cfg.get('nginx') and result.get('code')==0:
        result['diagnostic']=shell('journalctl -b -u logban -o cat --no-pager | tail -10; ls -ldZ /var/log/nginx; getfacl /var/log/nginx 2>/dev/null; grep -h /var/log/nginx /usr/lib/tmpfiles.d/*.conf')[-1050:]
    if result['success']:
        if cfg['empty_install'] and not rebooted or cfg.get('nginx'):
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
        if cfg['empty_install'] and not rebooted:
            empty=api('config')['config']
            result['empty_install']=empty['sources']==[] and empty['rules']==[]
            if not result['empty_install']: raise RuntimeError('Unexpected sources: '+str(empty['sources'])[:300])
            shell('systemctl start ssh.service || systemctl start sshd.service')
            presets=[('failed','failed','60s',5),('invalid','invalid-user','60s',3),('slow','failed','10m',15),('limit','max-attempts','5m',2)]
            new_rules=[dict(id='ssh-'+name+'-journal',enabled=True,type='rate',log_source='journal',path_regex='^/ssh/'+event+'$',window=w,threshold=n,group_by='ip',ignore_ips=[],action='dry_run') for name,event,w,n in presets]
            saved=api('config/rules',dict(revision=empty['revision'],add_sources=[dict(id='journal',path='',format='journald',log_format='')],add_rules=new_rules))
            result['added']=len(saved['config']['rules'])==4
            assert result['added']
            time.sleep(6)
        doc=json.loads(Path('/etc/logban/config.json').read_text())
        result['formats']=[s['format'] for s in doc['log_sources'].values()]
        rules=doc['engine']['rules']
        expected_action={'auto':'nftables','ipset-only':'iptables'}.get(cfg['scenario'],'dry_run')
        if cfg.get('nginx'):
            import nginx_guest
            if cfg['scenario']=='ipset-only':
                nginx_guest.run('! command -v nft')
            nginx_guest.verify(cfg['nginx'], doc, api, expected_action)
            journals = [k for k,v in doc['log_sources'].items() if v['format']=='journald']
            rules = [r for r in rules if r['log_source'] in journals]
            result['formats']=['journald']*len(journals)
        result['rule_mode']=len(rules)==4 and all(r['enabled'] and r['action']==expected_action for r in rules)
        # Test permissions on the running processes, not the installer account.
        journal_gid=shell("getent group systemd-journal | cut -d: -f3")
        def groups(unit):
            pid=shell('systemctl show -p MainPID --value '+unit)
            return shell("grep ^Groups: /proc/"+pid+"/status").split()[1:]
        if not journal_gid or journal_gid not in groups('logban') or journal_gid in groups('logban-web'):
            raise RuntimeError('Unexpected journal permissions')
        if Path('/run/logban-ssh-journal.sock').exists():
            raise RuntimeError('Obsolete helper is active')
        # Some cloud images start SSH only on first boot. SSH is the test
        # event producer. Do not start LogBan here: its autostart is under test.
        if rebooted:
            if shell('systemctl is-active --quiet ssh.service sshd.service ssh.socket sshd.socket && echo ready') != 'ready':
                send(dict(progress='Starting inactive SSH after reboot'))
                subprocess.run(['sh','-c','systemctl start ssh.service || systemctl start sshd.service'],check=True,timeout=30)
        # One local handshake without credentials. Read daemon counters after a graceful restart.
        handshake=shell('ssh -F /dev/null -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o PreferredAuthentications=none -o BatchMode=yes -o ConnectTimeout=4 lb-test-nobody@127.0.0.1 true')
        result['refused']='Permission denied' in handshake
        if not result['refused']:
            raise RuntimeError('SSH fixture unavailable: '+handshake[-160:])
        time.sleep(5)
        result['events']=shell("journalctl -b --no-pager -q -o cat _UID=0 _SYSTEMD_UNIT=ssh.service _SYSTEMD_UNIT=sshd.service _COMM=sshd _COMM=sshd-session _COMM=sshd-auth | grep -ic 'invalid user lb-test-nobody from'")
        shell('systemctl restart logban')
        time.sleep(2)
        stats=shell('journalctl -b -u logban --no-pager -o cat | grep "service stopped" | tail -1')
        result['stats']={k:int(v) for k,v in re.findall(r'\b(lines_read|parsed_requests|parse_failures|matching_requests)=(\d+)',stats)}
        result['restart']=shell('systemctl is-active logban')=='active'
        result['success']=result['restart'] and result['rule_mode'] and result['refused'] and result['formats']==['journald'] and result['stats'].get('parsed_requests')==1 and result['stats'].get('matching_requests')==1 and result['events']=='1'
        if not result['success']:
            raise RuntimeError(f"Unexpected SSH result: {result['formats']} {result['stats']} {result['events']}")
        # Verify a second service selected by an administrator-defined pattern.
        # Verify the running service can accept an empty configuration, then restore it.
        if cfg.get('scenario') == 'recovery':
            nginx_guest.recovery(cfg,rebooted)
        if cfg.get('firewall'):
            if cfg['scenario']=='firewall':
                # Prepare the second backend by updating the same installation.
                # Explicit selection must preserve existing observation rules.
                before=Path('/etc/logban/config.json').read_bytes()
                cfg['command']=cfg['command'].rsplit(cfg['firewall']['installer_args'],1)[0]+cfg['firewall']['second_args']
                result.pop('code',None)
                install(upgrade=True)
                if result.get('code')!=0 or Path('/etc/logban/config.json').read_bytes()!=before:
                    raise RuntimeError('Firewall upgrade failed: '+result.get('output','')[-350:])
            nginx_guest.firewall(cfg)
        if cfg.get('monitoring'):
            nginx_guest.monitor(cfg['nginx'], cfg['monitoring'], doc, api, result)
        if cfg['check_idle'] and not rebooted:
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
    if result['success'] and rebooted and cfg.get('captcha_upgrade'):
        # The clean install and reboot above must not deploy the checker.
        # Add it explicitly, then repeat --with-web alone to verify preservation.
        old_config=Path('/etc/logban/config.json').read_bytes()
        original_command=cfg['command']
        for suffix in (cfg['captcha_upgrade'],''):
            cfg['command']=original_command+' '+suffix
            result.pop('code',None)
            install(upgrade=True)
            if result.get('code')!=0 or not all(p.is_file() for p in (checker,keys,dropin)):
                raise RuntimeError('CAPTCHA installation failed: '+result.get('output','')[-250:])
            for unit in ('logban','logban-web','logban-challenge'):
                if shell('systemctl is-active '+unit)!='active' or shell('systemctl is-enabled '+unit)!='enabled':
                    raise RuntimeError('Inactive after CAPTCHA upgrade: '+unit)
            if suffix:
                original_keys=keys.read_bytes()
            if not original_keys or keys.read_bytes()!=original_keys or Path('/etc/logban/config.json').read_bytes()!=old_config:
                raise RuntimeError('CAPTCHA keys or LogBan configuration changed on upgrade')
        # This clean guest has no Nginx sites. Check the warning and
        # removal contract without modifying a customer configuration.
        for args in ('--local --setup-captcha-nginx','--remove-captcha --confirm-nginx-detached'):
            cfg['command']='sudo bash /opt/test/scripts/install.sh '+args
            result.pop('code',None)
            install(upgrade=True)
            if result.get('code')!=0:
                raise RuntimeError('CAPTCHA maintenance failed: '+result.get('output','')[-250:])
        if checker.exists() or keys.read_bytes()!=original_keys or shell('systemctl is-active logban-challenge')=='active':
            raise RuntimeError('CAPTCHA removal or key preservation failed')
        result['captcha_upgrade']=True
    if result['success'] and not rebooted and cfg.get('scenario') in ('clean','recovery'):
        # Install only after the initial boot. Wait for all
        # installed units on the next boot, keeping credentials on the guest disk.
        import shutil
        shutil.copyfile(__file__, '/root/verify.py')
        if cfg.get('nginx'):
            shutil.copyfile('/run/nginx_guest.py','/root/nginx_guest.py')
        unit=Path('/etc/systemd/system/verify-logban.service')
        unit.write_text("""[Unit]
After=nginx.service logban.service logban-web.service
[Service]
Type=oneshot
ExecStart=/usr/bin/python3 /root/verify.py
ExecStopPost=/usr/bin/systemctl --no-block poweroff
[Install]
WantedBy=multi-user.target
""")
        subprocess.run(['systemctl','enable',unit.name],check=True)
        with os.fdopen(os.open(state,os.O_CREAT|os.O_EXCL|os.O_WRONLY,0o600),'w') as f:
            json.dump(dict(cfg,boot=boot,password=password,config=Path('/etc/logban/config.json').read_text()),f)
except Exception:
    result["success"]=False
    result["exception"]=traceback.format_exc()
finally:
    send(result)
    serial.close()
