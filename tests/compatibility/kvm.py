"""Build once, then check each selected OS in a fresh KVM guest."""
import argparse
import base64
import datetime
import json
import subprocess
import tempfile
import time
import uuid
from pathlib import Path

from build_vm import build
from images import root, cfg, cache, image_path, images, prepare

repo = root.parents[1]
report = repo / 'compatibility.md'


def launch(key, payload, empty=False):
    base = image_path(key)
    settings = json.dumps(dict(
        command='sudo bash /opt/test/scripts/install.sh --local --web',
        empty_install=empty, check_idle=not empty and key == cfg['empty_check'],
        install_timeout=cfg['install_timeout']
    )).encode()
    files = [('/run/test-install.py', (root/'kvm_guest.py').read_bytes()),
             ('/run/logban-test.json', settings)]
    cloud=dict(ssh_pwauth=False,write_files=[dict(path=p,permissions='0600',encoding='b64',content=base64.b64encode(b).decode()) for p,b in files],
               runcmd=[['python3','/run/test-install.py'],['sync'],['poweroff']])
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
                        '-smp',str(cfg['cpu']),'-display','none','-monitor','none','-no-reboot',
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
        if not record['success']:
            print(record.get('exception') or record.get('output', '')[-600:])
        return record['success']


def update(key, status):
    # Partial runs preserve the dates and verdicts of the other OS versions.
    header, _, table = report.read_text().partition('<!-- matrix -->')
    previous = {}
    for line in table.splitlines():
        cells = [part.strip() for part in line.split('|')]
        if len(cells) == 7:
            previous[cells[3]] = cells[4:6]
    previous[key] = [datetime.datetime.now(datetime.timezone.utc).date().isoformat(), status]
    rows = ['| ОС | Версия | Ключ | Дата UTC | Результат |', '|---|---|---|---|---|']
    for name, item in images.items():
        date, result = previous.get(name, ('—', 'Не проверено'))
        rows.append(f"| {item['group']} | {item['version']} | {name} | {date} | {result} |")
    tmp = report.with_suffix('.md.tmp')
    tmp.write_text(header + '<!-- matrix -->\n\n' + '\n'.join(rows) + '\n')
    tmp.replace(report)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('keys', nargs='*', help='OS keys from kvm.json (default: all)')
    keys = parser.parse_args().keys or list(images)
    if set(keys) - images.keys():
        parser.error('Available: ' + ', '.join(images))
    failed = []
    with prepare(), tempfile.TemporaryDirectory(dir=cache) as directory:
        work = Path(directory)
        build(work)
        payload = work / 'payload.iso'
        subprocess.run(['genisoimage', '-quiet', '-R', '-o', payload, '-graft-points',
                        'logban='+str(work/'logban'), 'scripts='+str(repo/'scripts'),
                        'deploy='+str(repo/'deploy')], check=True)
        for key in keys:
            print(key, flush=True)
            try:
                passed = launch(key, payload)
                if passed and key == cfg['empty_check']:
                    # A second clean VM checks first-time setup without a log source.
                    passed = launch(key, payload, empty=True)
                status = '✅ Пройдено' if passed else '❌ Ошибка проверки'
            except Exception as error:
                print(key, error, flush=True)
                status = '⚠️ Ошибка стенда'
                passed = False
            update(key, status)
            print(key, status, flush=True)
            if not passed:
                failed.append(key)
    return int(bool(failed))


if __name__ == '__main__':
    raise SystemExit(main())
