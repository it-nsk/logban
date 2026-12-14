"""Build the working tree in an isolated apt-based KVM guest."""
import base64
import json
import re
import subprocess
import tarfile
import uuid
from pathlib import Path

from images import cache, cfg, digest, download, image_path, root


def go_archive(repo):
    version = re.search(r"(?m)^go (\S+)", (repo / 'go.mod').read_text())[1]
    name = f'go{version}.linux-amd64.tar.gz'
    releases = json.loads(subprocess.check_output([
        'curl', '-fsSL', '--retry', '2', 'https://go.dev/dl/?mode=json&include=all'
    ]))
    expected = next(f['sha256'] for r in releases for f in r['files'] if f['filename'] == name)
    archive = cache / 'go.tar.gz'
    if not archive.exists() or digest(archive, 'sha256') != expected:
        part = cache / (name + '.part')
        download('https://go.dev/dl/' + name, part)
        if digest(part, 'sha256') != expected:
            raise ValueError(f'Checksum mismatch for {name}')
        part.replace(archive)
    return archive


def build(work):
    repo = root.parents[1]
    settings = cfg['build']
    src = image_path(settings['image'])
    tool = go_archive(repo)

    def cmd(*args):
        subprocess.run(args, cwd=work, check=True, timeout=cfg['timeout'])

    files=subprocess.check_output(['git','-C',repo,'ls-files','-co','--exclude-standard','--','go.*','cmd','internal','scripts','deploy','web','examples','docs','README.md','.github','tests/integration','LICENSE'],text=True).splitlines()
    files=[f for f in files if (repo/f).is_file()]
    with tarfile.open(work/'source.tar.gz','w:gz') as archive:
        for f in files:
            archive.add(repo/f,arcname=f)
    cmd('genisoimage','-quiet','-J','-R','-o','input.iso','source.tar.gz',str(tool))
    config=dict(write_files=[dict(path='/run/build.sh',encoding='b64',content=base64.b64encode((root/'build_guest.sh').read_bytes()).decode())],
                runcmd=[['bash','/run/build.sh'],['sync'],['poweroff']])
    (work/'user').write_text('#cloud-config\n'+json.dumps(config))
    (work/'meta').write_text('instance-id: build-'+uuid.uuid4().hex+'\n')
    cmd('cloud-localds','seed.img','user','meta')
    cmd('qemu-img','create','-f','qcow2','-b',src,'-F','qcow2','disk',cfg['disk'])
    cmd('truncate','-s','96M','output')
    cmd('qemu-system-x86_64','-accel','kvm','-cpu','host','-m',str(settings['memory']),'-smp',str(settings['cpu']),'-display','none','-no-reboot',
        '-serial','file:'+str(cache/'build.log'),'-nic','user,model=virtio-net-pci',
        '-drive','file=disk,if=virtio,format=qcow2','-drive','file=seed.img,if=virtio,format=raw,readonly=on',
        '-drive','file=input.iso,if=virtio,format=raw,readonly=on','-drive','file=output,if=virtio,format=raw')

    with tarfile.open(work / 'output', 'r:gz') as archive:
        (work / 'logban').write_bytes(archive.extractfile('logban').read())
