"""Build once, then check each selected OS in a fresh KVM guest."""
import argparse
from concurrent.futures import FIRST_COMPLETED, ThreadPoolExecutor, wait
import base64
import datetime
import json
import subprocess
import tempfile
import time
import uuid
import fcntl
from pathlib import Path

from build_vm import build
from images import root, cfg, cache, image_path, images, prepare

repo = root.parents[1]
report = repo / 'compatibility.md'


def launch(key, base, payload, empty=False, scenario="clean"):
    nginx = scenario != "clean"
    firewall = scenario in ('firewall','auto','ipset-only')
    args = cfg['firewall']['installer_args' if scenario=='firewall' else 'auto_args'] if firewall else ''
    settings = json.dumps(dict(
        captcha_upgrade=cfg['captcha_upgrade']['argument'] if scenario=='clean' and not empty and key==cfg['captcha_upgrade']['image'] else None,
        scenario=scenario, recovery_timeout=cfg['recovery_timeout'],
        firewall=cfg['firewall'] if firewall else None,
        monitoring=cfg['monitoring'] if scenario == 'monitoring' else None,
        command='sudo bash /opt/test/scripts/install.sh --local --with-web' + (' '+args if args else ''),
        nginx=dict(cfg["nginx"], fallback=images[key].get("nginx_fallback")) if nginx else None, empty_install=empty, check_idle=not nginx and not empty and key == cfg['custom_parser_check'],
        install_timeout=cfg['install_timeout']
    )).encode()
    files = [('/run/test-install.py', (root/'kvm_guest.py').read_bytes()),
             ('/run/logban-test.json', settings)]
    if nginx:
        files.append(("/run/nginx_guest.py", (root/"nginx_guest.py").read_bytes()))
    cloud=dict(ssh_pwauth=False,write_files=[dict(path=p,permissions='0600',encoding='b64',content=base64.b64encode(b).decode()) for p,b in files],
               runcmd=[['python3','/run/test-install.py'],['sync'],['sh','-c','if test -f /root/check-boot; then systemctl reboot; else poweroff; fi']])
    with tempfile.TemporaryDirectory(dir=cache) as tmp:
        tmp=Path(tmp)
        (tmp/'user').write_text('#cloud-config\n'+json.dumps(cloud))
        (tmp/'meta').write_text('instance-id: logban-'+uuid.uuid4().hex+'\nlocal-hostname: logban-guest\n')
        subprocess.run(['cloud-localds','seed.img','user','meta'],cwd=tmp,check=True)
        size=json.loads(subprocess.check_output(['qemu-img','info','-f','qcow2','--output=json',base]))['virtual-size']
        # Never shrink an image whose original virtual size exceeds the default.
        subprocess.run(['qemu-img','create','-f','qcow2','-F','qcow2','-b',base,'disk.qcow2',
                        str(max(size,int(cfg['disk'].rstrip('G'))*1024**3))],cwd=tmp,check=True)
        serial=tmp/'guest.serial'
        with subprocess.Popen(['qemu-system-x86_64','-accel','kvm','-cpu','host','-m',str(cfg['memory']),
                        '-smp',str(cfg['cpu']),'-display','none','-monitor','none',
                        '-serial','file:'+str(tmp/'boot.log'),'-serial','file:'+str(serial),
                        '-drive','file=disk.qcow2,if=virtio,format=qcow2',
                        '-drive','file=seed.img,if=virtio,format=raw,readonly=on',
                        '-drive',f'file={payload},if=virtio,format=raw,readonly=on',
                        '-nic','user,model=virtio-net-pci'],cwd=tmp) as vm:
            # Distinguish missing cloud-init from an installer waiting for packages.
            start=time.monotonic()
            try:
                while vm.poll() is None:
                    elapsed=time.monotonic()-start
                    if elapsed>cfg['boot_timeout'] and not (serial.exists() and serial.stat().st_size):
                        raise RuntimeError('No guest signal after boot deadline')
                    if elapsed>cfg['timeout']:
                        raise RuntimeError('Guest timeout')
                    time.sleep(2)
            finally:
                if vm.poll() is None:
                    vm.kill()
                    vm.wait()
        # COM2 carries only guest JSON. Never interpret the response as shell input.
        record=json.loads(base64.b64decode(serial.read_bytes().strip().splitlines()[-1]))
        if 'success' not in record:
            raise RuntimeError('No guest result')
        if scenario in ('clean','recovery') and record['success'] and not record.get('reboot'):
            raise RuntimeError('No confirmed reboot')
        if scenario=='clean' and not empty and key==cfg['captcha_upgrade']['image'] and record['success'] and not record.get('captcha_upgrade'):
            raise RuntimeError('Missing CAPTCHA opt-in and upgrade result')
        if not record['success']:
            print(key, scenario, record.get('exception') or record.get('output', '')[-600:] or record)
        if scenario=='monitoring':
            with lock('report', blocking=True):
                record_api(key,record)
            # Retrying measures recovery time only. An unavailable first
            # response must still fail the run, even if the data later match.
            if record.get('first') != 200:
                print(key, 'first dashboard response:', record.get('first'), flush=True)
                return False
        return record['success']


def record_api(key, record):
    # This section precedes the matrix so partial runs preserve both verdicts.
    before, _, matrix = report.read_text().partition('<!-- summary -->')
    header, _, detail = before.partition('<!-- readiness -->')
    values = {}
    for line in detail.splitlines():
        fields = [v.strip() for v in line.strip('|').split('|')]
        if len(fields)==4 and fields[0] in images:
            values[fields[0]] = fields[1:]
    values[key] = [str(record.get(k,'—')) for k in ('live','first','ready_ms')]
    rows = ['## API событий до и после перезапуска LogBan','',
            'Первый HTTP-ответ сохраняется даже при успешной повторной проверке. Время в мс — до первого ответа 200 после возврата systemctl restart.','',
            '| Ключ ОС | До перезапуска | Первый ответ | До HTTP 200, мс |','|---|---|---|---|']
    for name in images:
        rows.append('| '+ ' | '.join([name]+values.get(name,['—']*3))+' |')
    tmp = report.with_suffix('.md.tmp')
    tmp.write_text(header+'<!-- readiness -->\n\n'+'\n'.join(rows)+'\n\n<!-- summary -->'+matrix)
    tmp.replace(report)


def update(key, status, scenario):
    # Partial runs preserve the dates and verdicts of the other OS versions.
    header, _, table = report.read_text().partition('<!-- matrix -->')
    header = header.partition('<!-- summary -->')[0]
    previous = {}
    for line in table.splitlines():
        cells = [part.strip() for part in line.split('|')]
        if len(cells) in (10, 12, 16, 20):
            previous[cells[3]] = cells[4:-1] + ['—']*(20-len(cells))
    current = previous.setdefault(key, ['—']*15)
    date = datetime.datetime.now(datetime.timezone.utc).date().isoformat()
    start = {'clean':0,'nginx':3,'monitoring':5,'recovery':7,'firewall':9,'auto':11,'ipset-only':13}[scenario]
    current[start:start+1+len(status)] = [date, *status]
    rows = ['| ОС | Версия | Ключ | Дата UTC | Автонастройка | Без источников → API | Nginx UTC | Nginx | HTTP UTC | Мониторинг | Ротация UTC | Ротация | Firewall UTC | Оба | Авто UTC | Авто | Только ipset UTC | Только ipset |', '|'+'---|'*18]
    # Report the first response separately even if a retry succeeded.
    immediate = {}
    for line in header.partition('<!-- readiness -->')[2].splitlines():
        fields = [v.strip() for v in line.strip('|').split('|')]
        if len(fields)==4 and fields[0] in images:
            immediate[fields[0]] = fields[2]
    summary = ['| ОС | Установка | Journald | Nginx | Мониторинг | Ротация | Оба | Авто | Только ipset | API сразу |',
               '|---|:---:|:---:|:---:|:---:|:---:|:---:|:---:|:---:|:---:|']
    for name, item in images.items():
        date, result, empty, tested, web, http_date, http, rd, recovery, fd, firewall, ad, auto, ipd, ipset = previous.get(name, ['—']*15)
        # A failed scenario does not tell us which component failed.
        # Only mark both columns green after both clean installs passed.
        verdict = '✅' if result == empty == '✅' else ('—' if date == '—' else '⚠️')
        code = immediate.get(name,'—')
        first = '—' if code=='—' else ('✅ 200' if code=='200' else '❌ '+code)
        summary.append(f"| {item['group']} {item['version']} | {verdict} | {verdict} | {web} | {http} | {recovery} | {firewall} | {auto} | {ipset} | {first} |")
        rows.append(f"| {item['group']} | {item['version']} | {name} | {date} | {result} | {empty} | {tested} | {web} | {http_date} | {http} | {rd} | {recovery} | {fd} | {firewall} | {ad} | {auto} | {ipd} | {ipset} |")
    tmp = report.with_suffix('.md.tmp')
    header += '<!-- summary -->\n\n' + '\n'.join(summary) + '\n\n## Подробные результаты установки\n\n'
    tmp.write_text(header + '<!-- matrix -->\n\n' + '\n'.join(rows) + '\n')
    tmp.replace(report)


def check_os(key, base, payload, scenario):
    status = []
    for empty in ((False,) if scenario != "clean" else (False, True)):
        print(key, 'empty' if empty else scenario, flush=True)
        try:
            passed = launch(key, base, payload, empty=empty, scenario=scenario)
            status.append('✅' if passed else '❌')
        except Exception as error:
            print(key, scenario, error, flush=True)
            status.append('⚠️')
    return status


def lock(name, blocking=False):
    handle = (cache / (name+'.lock')).open('a')
    try:
        fcntl.flock(handle, fcntl.LOCK_EX | (0 if blocking else fcntl.LOCK_NB))
    except BlockingIOError:
        handle.close()
        return None
    return handle


def free_slot():
    # Locks are shared by all runners using the same KVM cache. The kernel
    # releases them on process exit, including an interrupted test run.
    for index in range(cfg['parallel_os']):
        slot = lock(f'slot-{index}')
        if slot:
            return slot


def sequence(key, base, payload, stages, slot, owner):
    # Keep both leases until the last guest for this OS has powered off.
    with slot, owner:
        passed = True
        for stage in stages:
            status = check_os(key, base, payload, stage)
            with lock('report', blocking=True):
                update(key, status, stage)
                print(key, stage, status, flush=True)
            passed = passed and all(value=='✅' for value in status)
        return passed


def schedule(pending, payload, stages):
    failed = []
    with ThreadPoolExecutor(max_workers=cfg['parallel_os']) as pool:
        jobs = {}
        while pending or jobs:
            # Skip OS keys owned by another runner. A duplicate at the head
            # of the queue must not stall unrelated guests behind it.
            for key in list(pending):
                if len(jobs) >= cfg['parallel_os']:
                    break
                owner = lock('os-'+key)
                if owner is None:
                    continue
                slot = free_slot()
                if slot is None:
                    owner.close()
                    break
                jobs[pool.submit(sequence,key,pending.pop(key),payload,stages,slot,owner)] = key
            if not jobs:
                time.sleep(.5)
                continue
            # Wake immediately on a local completion. Poll for slots returned
            # by other processes only while there is spare local capacity.
            delay = .5 if pending and len(jobs)<cfg['parallel_os'] else None
            done, _ = wait(jobs, timeout=delay, return_when=FIRST_COMPLETED)
            for job in done:
                key = jobs.pop(job)
                if not job.result():
                    failed.append(key)
    return failed


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('keys', nargs='*', help='OS keys from kvm.json (default: all)')
    parser.add_argument('--scenario', choices=['clean','nginx','monitoring','recovery','firewall','auto','ipset-only'], action='append')
    args = parser.parse_args()
    stages = list(dict.fromkeys(args.scenario or ['clean']))
    keys = args.keys or list(images)
    if set(keys) - images.keys():
        parser.error('Available: ' + ', '.join(images))
    if 'ipset-only' in stages and any(images[key]['group'] not in ('Ubuntu','Debian') for key in keys):
        parser.error('ipset-only requires explicit Debian or Ubuntu image keys (APT fixture)')
    if not isinstance(cfg['parallel_os'],int) or cfg['parallel_os']<1:
        parser.error('parallel_os must be a positive integer')
    failed, pending = [], {}
    with prepare():
        # Protect the image manifest only during preparation, never across
        # the test matrix. Image validation does not consume guest slots.
        for key in dict.fromkeys(keys):
            try:
                pending[key] = image_path(key)
            except Exception as error:
                print(key, error, flush=True)
                with lock('report', blocking=True):
                    for stage in stages:
                        update(key, ['⚠️']*(2 if stage=='clean' else 1), stage)
                failed.append(key)
    with tempfile.TemporaryDirectory(dir=cache) as directory:
        work = Path(directory)
        with lock('build', blocking=True):
            while not (slot := free_slot()):
                time.sleep(.5)
            with slot, prepare():
                build(work)
        payload = work / 'payload.iso'
        subprocess.run(['genisoimage', '-quiet', '-R', '-o', payload, '-graft-points',
                        'logban='+str(work/'logban'), 'scripts='+str(repo/'scripts'),
                        'deploy='+str(repo/'deploy')], check=True)
        failed.extend(schedule(pending, payload, stages))
    return int(bool(failed))


if __name__ == '__main__':
    raise SystemExit(main())
