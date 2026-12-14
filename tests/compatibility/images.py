"""One persistent queue, with resumable downloads and atomic status updates."""
import fcntl, hashlib, json, re, os, subprocess
from pathlib import Path
from urllib.parse import urljoin

root=Path(__file__).resolve().parent
cfg=json.loads((root/'kvm.json').read_text())
cache=Path(cfg['cache']).expanduser()

def digest(path,algorithm):
    with path.open('rb') as f:
        return hashlib.file_digest(f,algorithm).hexdigest()

def download(url,p):
    subprocess.run(['curl','-fLsS','--proto','=https','--proto-redir','=https',
                    '--retry','3','--connect-timeout','20','--speed-time','90',
                    '--speed-limit','4096','-C','-','-o',str(p),url],check=True)

def fetch(i):
    url=i['url']
    d=cache/i['key']
    d.mkdir(parents=True,exist_ok=True)
    name=url.split('/')[-1]
    final=d/name
    part=d/(name+'.part')
    if not final.exists():
        download(url,part)
    src=final if final.exists() else part
    info=json.loads(subprocess.check_output(['qemu-img','info','--output=json','-f','qcow2',src]))
    if 'backing-filename' in info:
        raise ValueError('external backing file')
    algorithm='sha256'
    verified=False
    if i['checksum']:
        key=i['checksum']
        sums=d/'checksums.txt'
        check=url+key if key.startswith('.') else urljoin(url,key)
        subprocess.run(['curl','--proto','=https','-fsSL','--retry','2',check,'-o',sums],check=True)
        if i['group']=='Ubuntu':
            subprocess.run(['curl','-fsSL',check+'.gpg','-o',d/'signature'],check=True)
            subprocess.run(['gpgv','--keyring','/usr/share/keyrings/ubuntu-cloudimage-keyring.gpg',d/'signature',sums],check=True)
        lines=sums.read_text().splitlines()
        # Single-file sidecars may name the dated target of a "latest" link.
        hashes=[h for l in lines for h in re.findall(r'\b(?:[a-fA-F0-9]{128}|[a-fA-F0-9]{64})\b',l) if name in l or key.startswith('.')]
        if len(set(hashes))!=1:
            raise ValueError('ambiguous checksum')
        algorithm='sha512' if len(hashes[0])==128 else 'sha256'
        if digest(src,algorithm)!=hashes[0].lower():
            raise ValueError('checksum mismatch')
        verified=True
    sha=digest(src,'sha256')
    if src==part:
        part.rename(final)
    return dict(status='verified' if verified else 'downloaded',sha256=sha,bytes=final.stat().st_size)


images = {item['key']: item for item in cfg['images']}


def prepare():
    if not os.access('/dev/kvm', os.R_OK | os.W_OK):
        raise SystemExit('Run on a Linux KVM host')
    os.umask(0o077)
    cache.mkdir(parents=True, exist_ok=True)
    lock = (cache / 'batch.lock').open('a')
    fcntl.flock(lock, fcntl.LOCK_EX)
    return lock


def image_path(key):
    item = images[key]
    path = cache / key / item['url'].split('/')[-1]
    # Cloud URLs can change. Keep the previously verified snapshot until removed.
    manifest = cache / 'queue.json'
    state = json.loads(manifest.read_text()) if manifest.exists() else {}
    entry = state.get(key, {})
    if path.exists() and entry.get('status') == 'verified':
        if digest(path, 'sha256') != entry['sha256']:
            raise ValueError(f'Checksum mismatch for {key}')
    else:
        state[key] = fetch(item)
        if state[key]['status'] != 'verified':
            raise ValueError(f'No verified checksum for {key}')
        tmp = manifest.with_suffix('.tmp')
        tmp.write_text(json.dumps(state, indent=2))
        tmp.replace(manifest)
    return path


if __name__ == '__main__':
    with prepare():
        for key in images:
            print(image_path(key), flush=True)
