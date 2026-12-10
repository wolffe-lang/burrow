#!/usr/bin/env python3
"""Full-wrapper asset-cache controls, with a recording container engine."""
import hashlib
import io
import json
import os
import re
from pathlib import Path
import shutil
import subprocess
import sys
import tarfile
import tempfile
import tomllib

ROOT = Path(__file__).resolve().parent.parent
FAKE = r'''#!/usr/bin/env python3
import json,os,subprocess,sys
from pathlib import Path
args=sys.argv[1:]
with Path(os.environ['FAKE_CALLS']).open('a') as out: out.write(json.dumps(args)+'\n')
if args[0]=='info':
 osname,arch=os.environ.get('FAKE_PLATFORM','linux/amd64').split('/')
 print(json.dumps({'host':{'os':osname,'arch':arch}})); sys.exit(0)
if args[:2]==['image','inspect']:
 ref=args[-1]; key=ref.rsplit(':',1)[1]
 print(json.dumps([{'Id':'a'*64,'Os':'linux','Architecture':os.environ.get('FAKE_PLATFORM','linux/amd64').split('/')[1], 'Config':{'Labels':{'org.wolffe-lang.burrow.oracle-identity':key}}}]))
 sys.exit(0)
if args[0]=='run':
 env=dict(os.environ,BURROW_IN_CONTAINER='1')
 if 'tools/oracle-assets' in args:
  i=args.index('tools/oracle-assets')
  sys.exit(subprocess.call([sys.executable,'-I',*args[i:]],env=env))
 if 'sh' in args:
  i=args.index('sh'); sys.exit(subprocess.call(['/bin/sh',*args[i+1:]],env=env))
sys.exit('unexpected engine command')
'''


def sha(p): return hashlib.sha256(p.read_bytes()).hexdigest()


class Fixture:
    def __init__(self):
        parent=ROOT/'target/oracle-assets-fixtures'; parent.mkdir(parents=True,exist_ok=True)
        self.temp=tempfile.TemporaryDirectory(dir=parent); self.root=Path(self.temp.name)
        for name in ('tools','ci','home','tmp','.wolf-bin/std','.oracle/openssh-10.0p2/bin','.oracle/openssh-10.0p2/sbin','.oracle/openssh-10.0p2/libexec','.oracle/build/gnupg'):
            (self.root/name).mkdir(parents=True,exist_ok=True)
        for name in ('tools/oracle-assets','tools/oracle-image','tools/in-container','ci/oracle-image-contract.json','ci/oracle-assets-contract.json','ci/oracle.Containerfile','ci/oracle-inputs.lock','ci/oracle-inputs','wolf-toolchain.toml','burrow-oracle.toml'):
            if (ROOT/name).exists(): shutil.copy2(ROOT/name,self.root/name)
        tool=tomllib.loads((self.root/'wolf-toolchain.toml').read_text())
        oracle=tomllib.loads((self.root/'burrow-oracle.toml').read_text())['oracle']
        for name in ('wolf','lupin'):
            p=self.root/'.wolf-bin'/name
            p.write_text('#!/bin/sh\nprintf \'%s\\n\' \''+tool[name]['version_line']+'\'\n')
            if name=='wolf':
                with p.open('a') as out:
                    out.write("printf '%s\\n' 'paired with lupin 0.1.63 (reference interpreter), pin 5f1f1c949582f53121e4047bc83c86f23ff72240'\n")
            p.chmod(0o755)
        (self.root/'.wolf-bin/std/STD-REV').write_text(tool['std']['rev']+'\n')
        target='x86_64-unknown-linux-gnu'
        (self.root/'.wolf-bin/STAMP').write_text(f"{target} wolf={tool['wolf'][target]} lupin={tool['lupin'][target]} std={tool['std']['rev']}\n")
        pin=self.root/'burrow-oracle.toml'; text=pin.read_text()
        self.prefix=Path('.oracle/openssh-10.0p2')
        for name,rel in (('ssh','bin/ssh'),('sshd','sbin/sshd'),('ssh_keygen','bin/ssh-keygen')):
            p=self.root/self.prefix/rel
            p.write_text('#!/bin/sh\nprintf \'%s\\n\' \''+oracle['version_line']+'\' >&2\n' if name=='ssh' else 'fixture '+name+'\n'); p.chmod(0o755)
            text=text.replace(oracle[name+'_sha256'],sha(p))
        pin.write_text(text); oracle=tomllib.loads(text)['oracle']
        keys=sorted(k for k in oracle if not k.endswith('_sha256') or k in ('sha256','sig_sha256','key_sha256'))
        stamp=hashlib.sha256(repr([(k,oracle[k]) for k in keys]).encode()).hexdigest()
        (self.root/'.oracle/STAMP').write_text(stamp+'\n')
        (self.root/'.wolf-bin/libwolf_rt.a').write_bytes(b'fixture runtime archive\n')
        for name in ('sftp-server','sshd-session','sshd-auth','ssh-keysign','ssh-pkcs11-helper','ssh-sk-helper','additional-runtime-helper'):
            p=self.root/self.prefix/'libexec'/name; p.write_text('installed '+name+'\n'); p.chmod(0o755)
        (self.root/'.oracle/build/gnupg/private-scratch-sentinel').write_text('synthetic non-key scratch\n')
        (self.root/'.oracle/build/gnupg').chmod(0)
        self.engine=self.root/'engine'; self.engine.write_text(FAKE); self.engine.chmod(0o755)
        self.calls=self.root/'calls.jsonl'; self.calls.write_text('')
        self.env=dict(PATH=os.environ.get('PATH','/usr/bin:/bin'),HOME=str(self.root/'home'),TMPDIR=str(self.root/'tmp'),SHELL='/bin/sh',LC_ALL='C',BURROW_ENGINE=str(self.engine),FAKE_CALLS=str(self.calls))
    def __enter__(self): return self
    def __exit__(self,*args):
        (self.root/'.oracle/build/gnupg').chmod(0o700)
        self.temp.cleanup()
    def helper(self,*args,ok=True):
        p=subprocess.run([sys.executable,'-I','tools/oracle-assets',*args],cwd=self.root,env=self.env,capture_output=True,text=True,timeout=40)
        assert (p.returncode==0)==ok,f"exit={p.returncode} expected_ok={ok} stdout={p.stdout!r} stderr={p.stderr!r}"
        return p
    def identity(self): return json.loads(self.helper('identity').stdout)
    def paths(self):
        d=self.root/self.identity()['cache_path']; return d/'assets.tar',d/'metadata.json'
    def pack(self): self.helper('pack'); return self.paths()
    def manifest(self):
        archive,_=self.paths()
        with tarfile.open(archive) as t: return json.load(t.extractfile('ASSETS.json'))


def readable():
    with Fixture() as f:
        if not (f.root/'tools/oracle-assets').exists():
            # The existing workflow archives these raw directories as the host
            # user. A protected build-scratch directory makes tar fail, as in
            # the hosted save logs. The replacement must not traverse it.
            p=subprocess.run(['tar','-cf',str(f.root/'legacy.tar'),'.wolf-bin','.oracle'],cwd=f.root,env=f.env,capture_output=True,text=True)
            assert p.returncode==0,f"legacy raw cache is unreadable: exit={p.returncode} {p.stderr.strip()}"
        archive,meta=f.pack()
        with archive.open('rb') as stream: assert stream.read(1)
        assert meta.is_file() and not archive.is_symlink()


def inventory():
    with Fixture() as f:
        f.pack(); names={e['path'] for e in f.manifest()['files']}
        for name in ('sftp-server','sshd-session','sshd-auth','ssh-keysign','ssh-pkcs11-helper','ssh-sk-helper','additional-runtime-helper'):
            assert str(f.prefix/'libexec'/name) in names,'lost installed helper '+name
        assert '.wolf-bin/std/STD-REV' in names and '.oracle/STAMP' in names
        (f.root/f.prefix/'libexec/sshd-auth').unlink()
        f.helper('pack',ok=False)


def cold_warm():
    with Fixture() as f:
        archive,_=f.pack(); canonical=archive.read_bytes()
        for entry in f.manifest()['files']:
            if entry['type']=='file': os.utime(f.root/entry['path'],(123456789,123456789))
        f.pack(); assert archive.read_bytes()==canonical,'mtime changed the canonical archive'
        before={p:sha(f.root/p) for p in ('.wolf-bin/wolf',str(f.prefix/'bin/ssh'),str(f.prefix/'libexec/sshd-session'))}
        shutil.rmtree(f.root/'.wolf-bin'); shutil.rmtree(f.root/f.prefix); (f.root/'.oracle/STAMP').unlink()
        f.helper('restore')
        assert all(sha(f.root/p)==value for p,value in before.items())
        f.helper('verify-cache')


def fresh_warm(f):
    f.pack()
    shutil.rmtree(f.root/'.wolf-bin'); shutil.rmtree(f.root/f.prefix)
    (f.root/'.oracle/STAMP').unlink()
    shutil.rmtree(f.root/'target/evidence')
    f.helper('restore')
    assert not (f.root/'target/evidence/oracle-assets-produced.json').exists(),'warm path inherited a cold receipt'


def warm_receipt():
    with Fixture() as f:
        fresh_warm(f)
        evidence=f.root/'target/evidence'
        # A rootful image can create this first on a warm job. Simulate the
        # host's lack of write permission without requiring root in this row.
        made_by_image=not evidence.exists()
        evidence.mkdir(parents=True,exist_ok=True)
        receipt=evidence/'oracle-assets-produced.json'
        receipt.write_text('stale image-created receipt\n'); receipt.chmod(0o444)
        if made_by_image: evidence.chmod(0o500)
        try:
            f.pack()
            f.helper('check-save','true')
        finally:
            evidence.chmod(0o700)


def linux_step(text,title):
    linux=text.split('\n  linux:\n',1)[1].split('\n  macos:\n',1)[0]
    return linux.split('      - name: '+title+'\n',1)[1].split('      - name:',1)[0]


def warm_build():
    with Fixture() as f:
        fresh_warm(f)
        for name,data in (('check-fmt','#!/bin/sh\nexit 0\n'),('build',"#!/bin/sh\nset -eu\nfor tier in native release; do\n mkdir -p target/$tier\n printf '#!/bin/sh\\nexit 0\\n' > target/$tier/burrow\n chmod 755 target/$tier/burrow\ndone\n")):
            p=f.root/'tools'/name; p.write_text(data); p.chmod(0o755)
        text=(ROOT/'.github/workflows/ci.yml').read_text()
        build=linux_step(text,'Format and both compiler tiers')
        gate=re.search(r'^        if: (.*)$',build,re.M)
        expected="${{ !cancelled() && steps.stage.outcome == 'success' }}"
        # Warm restore/staging succeeded, but an earlier independent control
        # failed. No if: means Actions' implicit success(), hence no build.
        selected=gate is not None and gate[1]==expected
        if selected:
            command=re.search(r'^        run: (.*)$',build,re.M)[1]
            result=subprocess.run(['/bin/sh','-c',command],cwd=f.root,env=f.env,capture_output=True,text=True)
            assert result.returncode==0,result.stderr
        for tier in ('native','release'):
            p=f.root/'target'/tier/'burrow'
            assert p.is_file() and os.access(p,os.X_OK),f'warm restore followed by an earlier failed control skipped {tier} product build'
        assert '        id: build\n' in build
        expected="${{ !cancelled() && steps.build.outcome == 'success' }}"
        for title in ('Unit rows on the checked machine, native and lupin','Transport rows against the pinned sshd, native','Transport rows against the pinned sshd, release','Session rows against the pinned sshd, ssh and ssh-keygen, native','Session rows against the pinned sshd, ssh and ssh-keygen, release','Keystroke timing rows against the pinned ssh and sshd, native','Keystroke timing rows against the pinned ssh and sshd, release','Hostile-peer rows (tools/fakeserver.py), native','Hostile-peer rows (tools/fakeserver.py), release','Server rows against the pinned sshd, native','Server rows against the pinned sshd, release','Hostile-client rows (tools/fakeclient.py), native','Hostile-client rows (tools/fakeclient.py), release'):
            body=linux_step(text,title)
            assert re.search(r'^        if: (.*)$',body,re.M)[1]==expected,'dependent row can run without a successful product build: '+title


def identity_changes():
    with Fixture() as f:
        initial=f.identity()
        for name in ('wolf-toolchain.toml','burrow-oracle.toml','tools/oracle-assets'):
            p=f.root/name; before=p.read_bytes(); p.write_bytes(before+b'\n# identity mutation\n')
            assert f.identity()['identity']!=initial['identity'],name
            p.write_bytes(before)
        f.env['FAKE_PLATFORM']='linux/arm64'
        assert f.identity()['identity']!=initial['identity']
        f.env.pop('FAKE_PLATFORM')
        f.pack(); archive,meta=f.paths(); old_archive=archive.read_bytes(); old_meta=meta.read_bytes()
        f.env['FAKE_PLATFORM']='linux/arm64'; archive,meta=f.paths(); archive.parent.mkdir(parents=True); archive.write_bytes(old_archive); meta.write_bytes(old_meta)
        f.helper('restore',ok=False)


def corruption():
    with Fixture() as f:
        archive,_=f.pack()
        with archive.open('r+b') as out: out.seek(-1,2); out.write(bytes([1]))
        f.helper('restore',ok=False)
        f.helper('verify-cache',ok=False)


def unsafe_archive(f,name,kind='file',link=''):
    archive,meta=f.pack()
    with tarfile.open(archive) as t:
        manifest=json.load(t.extractfile('ASSETS.json'))
        old=[(m,t.extractfile(m).read() if m.isfile() else None) for m in t if m.name!='ASSETS.json']
    data=b'not private data\n'
    entry=dict(path=name,type=kind,mode=0o644,size=len(data) if kind=='file' else 0)
    if kind=='file': entry['sha256']=hashlib.sha256(data).hexdigest()
    else: entry['link']=link
    manifest['files'].append(entry); manifest['files'].sort(key=lambda e:e['path'])
    encoded=json.dumps(manifest,sort_keys=True,separators=(',',':')).encode()
    with tarfile.open(archive,'w',format=tarfile.GNU_FORMAT) as t:
        h=tarfile.TarInfo('ASSETS.json'); h.size=len(encoded); t.addfile(h,io.BytesIO(encoded))
        for m,b in old: t.addfile(m,io.BytesIO(b) if b is not None else None)
        h=tarfile.TarInfo(name); h.mode=0o644
        if kind=='file': h.size=len(data); t.addfile(h,io.BytesIO(data))
        else: h.type=tarfile.SYMTYPE if kind=='symlink' else tarfile.LNKTYPE; h.linkname=link; t.addfile(h)
    m=json.loads(meta.read_text()); m.update(archive_sha256=sha(archive),archive_bytes=archive.stat().st_size,inventory_sha256=hashlib.sha256(encoded).hexdigest()); meta.write_text(json.dumps(m))


def path_safety():
    for name,kind,link in (('../../escape','file',''),('/absolute','file',''),('.oracle/build/scratch','file',''),('.wolf-bin/escape','symlink','../../escape'),('.wolf-bin/hard','hardlink','../escape')):
        with Fixture() as f:
            unsafe_archive(f,name,kind,link)
            # Only verify the malicious fixture, never extract it, including
            # when testing a deliberately disabled path guard.
            f.helper('verify-cache',ok=False)


def no_row_data():
    with Fixture() as f:
        for name in ('target/row-data','home/row-data','.oracle/build/other-scratch'):
            p=f.root/name; p.parent.mkdir(parents=True,exist_ok=True); p.write_text('not a key\n')
        f.pack(); names={e['path'] for e in f.manifest()['files']}
        assert not any(p.startswith(('target/','home/','.oracle/build')) for p in names)


def save_fatal():
    with Fixture() as f:
        f.pack()
        for hit in ('false','','True','warning'):
            f.helper('check-save',hit,ok=False)
        f.helper('check-save','true')
        archive,_=f.paths(); archive.unlink()
        f.helper('check-save','true',ok=False)
    with Fixture() as f:
        f.pack(); receipt=f.root/'target/evidence/oracle-assets-produced.json'; expected=receipt.read_bytes()
        (f.root/f.prefix/'libexec/additional-runtime-helper').write_text('different server payload\n')
        f.pack(); receipt.write_bytes(expected)
        f.helper('check-save','true',ok=False)


def wiring():
    text=(ROOT/'.github/workflows/ci.yml').read_text()
    for token in ('oracle-assets-identity','oracle-assets-cache','oracle-assets-saved','tools/oracle-assets restore','tools/oracle-assets pack','tools/oracle-assets check-save','fail-on-cache-miss: true','ci/oracle-assets-test.py'):
        assert token in text,'missing checked asset-cache wiring: '+token
    assert 'name: Cache digest-pinned oracle and toolchain' not in text
    stage=text.index('tools/fetch-toolchain && tools/fetch-oracle')
    assert text.index('tools/oracle-assets restore')<stage<text.index('tools/oracle-assets pack')<text.index('tools/oracle-assets check-save')
    for title in ('Require an exact-key server round-trip after save','Fail unless the saved payload matches the verified package'):
        block=text.split('- name: '+title,1)[1].split('      - name:',1)[0]
        assert 'continue-on-error' not in block,'save verification can be ignored'
        assert "steps.oracle-assets-cache.outputs.cache-hit != 'true'" in block


def main():
    rows=[('asset-cache-readable',readable),('asset-cache-helper-inventory',inventory),('asset-cache-cold-warm',cold_warm),('asset-cache-warm-receipt',warm_receipt),('asset-cache-warm-build',warm_build),('asset-cache-pin-platform',identity_changes),('asset-cache-corruption',corruption),('asset-cache-path-safety',path_safety),('asset-cache-no-row-data',no_row_data),('asset-cache-save-fatal',save_fatal),('asset-cache-wiring',wiring)]
    assert [name for name,_ in rows]==json.loads((ROOT/'ci/oracle-assets-contract.json').read_text())['required_rows']
    failed=0
    for name,fn in rows:
        try: fn(); print('PASS '+name,flush=True)
        except Exception as error: failed+=1; print(f'FAIL {name} {type(error).__name__}: {error}',flush=True)
    return failed


if __name__=='__main__': sys.exit(main())
