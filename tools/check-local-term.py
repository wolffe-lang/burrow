#!/usr/bin/env python3
"""Guard the byte-gated native self-raised TERM witness; no SSH or keys here."""
import copy
import importlib.machinery
import importlib.util
import json
import os
from pathlib import Path
import pty
import re
import select
import shutil
import signal
import subprocess
import sys
import tempfile
import time
import tty
from types import SimpleNamespace
from unittest.mock import patch

ROOT = Path(__file__).resolve().parent.parent
NONCE = '0123456789abcdef01234567'
CONTRACT = json.loads((ROOT/'ci/local-term-contract.json').read_text())


def load(name,path):
    loader=importlib.machinery.SourceFileLoader(name,str(path))
    spec=importlib.util.spec_from_loader(name,loader)
    module=importlib.util.module_from_spec(spec); loader.exec_module(module)
    return module


PROC = load('term_test_localproc',ROOT/'tools/localproc.py')
BOOTSTRAP = '''#define main term_probe_main
#include "PROBE_SOURCE"
#undef main
static void caught(int signo) { (void)signo; }
int main(int argc, char **argv) {
    struct sigaction action;
    sigset_t mask;
    if (argc != 3) return 99;
    memset(&action, 0, sizeof(action));
    sigemptyset(&action.sa_mask);
    if (strcmp(argv[1], "caught") == 0 || strcmp(argv[1], "ignored") == 0) {
        action.sa_handler = strcmp(argv[1], "caught") == 0 ? caught : SIG_IGN;
        if (sigaction(SIGTERM, &action, NULL) != 0) return 99;
    } else if (strcmp(argv[1], "blocked") == 0) {
        sigemptyset(&mask); sigaddset(&mask, SIGTERM);
        if (sigprocmask(SIG_BLOCK, &mask, NULL) != 0) return 99;
    } else return 99;
    return term_probe_main(argc-1, argv+1);
}
'''


class Probe:
    def __enter__(self):
        parent=ROOT/'target/term-probe-controls'; parent.mkdir(parents=True,exist_ok=True)
        self.temp=tempfile.TemporaryDirectory(dir=parent); self.root=Path(self.temp.name)
        for name in ('home','tmp'): (self.root/name).mkdir()
        self.env=dict(PATH=os.environ.get('PATH','/usr/bin:/bin'),SHELL='/bin/sh',HOME=str(self.root/'home'),TMPDIR=str(self.root/'tmp'),LC_ALL='C')
        self.binary=self.root/'term-probe'; self.bootstrap=self.root/'start-facts-probe'
        source=ROOT/'tools/local-term-probe.c'
        cc=shutil.which('cc'); assert cc,'cc is required, not a skip'
        flags=[cc,'-std=c11','-D_POSIX_C_SOURCE=200809L','-Wall','-Wextra','-Werror']
        p=subprocess.run([*flags,str(source),'-o',str(self.binary)],env=self.env,capture_output=True,text=True)
        assert p.returncode==0,'TERM probe compile failed: '+p.stderr[-800:]
        boot=self.root/'start-facts.c'; boot.write_text(BOOTSTRAP.replace('PROBE_SOURCE',str(source)))
        p=subprocess.run([*flags,str(boot),'-o',str(self.bootstrap)],env=self.env,capture_output=True,text=True)
        assert p.returncode==0,'TERM start-facts fixture compile failed: '+p.stderr[-800:]
        return self
    def __exit__(self,*args): self.temp.cleanup()
    def start(self,argv=None,**extra):
        p=subprocess.Popen(argv or [str(self.binary),NONCE],stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=subprocess.PIPE,
                           start_new_session=True,env=self.env,**extra)
        return p,PROC.OwnedChild(p)
    def finish(self,p,child,timeout=13):
        try:
            child.wait(timeout=timeout)
            out,err=p.communicate()
            return p.returncode,out,err
        finally:
            if p.poll() is None:
                # Overrun cleanup is never counted as the positive witness.
                child.stop(); p.communicate()
            for stream in (p.stdin,p.stdout,p.stderr):
                if stream is not None: stream.close()
    def exchange(self,byte):
        p,child=self.start(); ready=b''; master=slave=None
        try:
            end=time.monotonic()+3
            while b'\n' not in ready and time.monotonic()<end:
                if select.select([p.stdout],[],[],0.1)[0]:
                    chunk=os.read(p.stdout.fileno(),4096)
                    if not chunk: break
                    ready+=chunk
            assert ('TERM_READY '+NONCE+' pid=').encode() in ready,repr(ready)
            if byte is not None:
                master,slave=pty.openpty(); tty.setraw(slave)
                os.write(master,byte)
                assert select.select([slave],[],[],1)[0],'pty did not forward the byte'
                forwarded=os.read(slave,1); assert forwarded==byte
                p.stdin.write(forwarded); p.stdin.flush()
            rc,out,err=self.finish(p,child)
            return rc,ready+out,err
        finally:
            if p.poll() is None: child.stop(); p.communicate()
            for fd in (master,slave):
                if fd is not None: os.close(fd)


def byte_gate():
    with Probe() as probe:
        rc,out,err=probe.exchange(bytes.fromhex(CONTRACT['trigger_hex']))
        assert rc==-signal.SIGTERM,f'self-raised TERM expected, rc={rc}, out={out!r}, err={err!r}'
        assert ('TERM_SELF_RAISE '+NONCE).encode() in out
        rc,out,err=probe.exchange(b'x')
        assert rc==90 and b'TERM_SELF_RAISE' not in out,(rc,out,err)


def start_facts():
    with Probe() as probe:
        for mode in ('caught','ignored','blocked'):
            p,child=probe.start([str(probe.bootstrap),mode,NONCE])
            # Refusal must happen before input; do not race an already-exited
            # refusing child by writing into its closed pipe.
            rc,out,err=probe.finish(p,child)
            assert rc==90 and b'TERM_READY' not in out and b'TERM_SELF_RAISE' not in out,(mode,rc,out,err)
        for controlling in (False,True):
            master,slave=pty.openpty()
            try:
                if controlling:
                    def ctty():
                        import fcntl,termios
                        fcntl.ioctl(slave,termios.TIOCSCTTY,0)
                    p,child=probe.start(pass_fds=(slave,),preexec_fn=ctty)
                else:
                    # A tty on stdout alone is enough to invalidate no-pty.
                    p=subprocess.Popen([str(probe.binary),NONCE],stdin=subprocess.PIPE,stdout=slave,stderr=subprocess.PIPE,start_new_session=True,env=probe.env)
                    child=PROC.OwnedChild(p)
                rc,out,err=probe.finish(p,child)
                assert rc==90,(controlling,rc,out,err)
            finally: os.close(master); os.close(slave)


def deadline():
    with Probe() as probe:
        rc,out,err=probe.exchange(None)
        assert rc==91 and b'TERM_DEADLINE' in out and b'TERM_SELF_RAISE' not in out,(rc,out,err)


def source_boundary():
    source=(ROOT/'tools/local-term-probe.c').read_text()
    assert len(re.findall(r'\braise\s*\(\s*SIGTERM\s*\)',source))==1,'one self-only TERM raise required'
    assert not re.search(r'\b(?:kill|killpg|pthread_kill|sigqueue|system|popen|fork|exec\w*)\s*\(',source),'external/group/shell signal operation'
    assert CONTRACT['origin']=='self-raised by a test probe on the 0x03 byte the client forwarded'
    assert CONTRACT['remote_pty'] is False and CONTRACT['client_exit']==255


def verdict():
    m=load('term_judge_tool',ROOT/'tools/check-server-local')
    assert hasattr(m,'judge_no_pty_term'),'missing live no-pty TERM judge'
    attrs=[0,0,0,0,0,0,[]]
    ready=('TERM_READY '+NONCE+' pid=123 no_pty=1 default=1 unblocked=1\n').encode()
    raised=('TERM_SELF_RAISE '+NONCE+' pid=123 byte=03 signal=TERM\n').encode()
    result=(255,ready+raised,attrs,copy.deepcopy(attrs))
    logs=['time burrowd[12]: from UNKNOWN port 0 user test outcome ok signal TERM']
    forwarded=[dict(nonce=NONCE,hex='03')]
    assert m.judge_no_pty_term(result,NONCE,logs,forwarded)==123
    bad=[]
    for rc in (0,90,91,-signal.SIGINT): bad.append(((rc,result[1],attrs,attrs),logs,forwarded))
    for transcript in (ready,raised,raised+ready,result[1]+b'TERM_DEADLINE\n',result[1].replace(b'no_pty=1',b'no_pty=0'),result[1].replace(b'default=1',b'default=0'),result[1].replace(b'unblocked=1',b'unblocked=0'),ready+raised.replace(b'pid=123',b'pid=124')):
        bad.append(((255,transcript,attrs,attrs),logs,forwarded))
    for lines in ([],logs+logs,[logs[0].replace('signal TERM','signal INT')],[logs[0].replace('signal TERM','status 255')]): bad.append((result,lines,forwarded))
    for sent in ([],[dict(nonce=NONCE,hex='04')],[dict(nonce='f'*24,hex='03')]): bad.append((result,logs,sent))
    changed=copy.deepcopy(attrs); changed[0]=1; bad.append(((255,result[1],attrs,changed),logs,forwarded))
    for observation,lines,sent in bad:
        try: m.judge_no_pty_term(observation,NONCE,lines,sent)
        except m.Fail: pass
        else: raise AssertionError('invalid TERM observation accepted: '+repr((observation,lines,sent)))


def wired():
    source=(ROOT/'tools/check-server-local').read_text()
    for token in ('def local_no_pty_term(', 'def local_no_pty_term_system(', 'local-term-probe.c', 'check-local-term.py', 'ci/local-term-contract.json'):
        assert token in source,'missing TERM entrypoint wiring: '+token
    assert 'def local_signal(' in source and 'def local_tty(' in source,'existing INT witnesses removed'
    m=load('term_wiring_tool',ROOT/'tools/check-server-local'); calls=[]
    def run(argv,**kwargs):
        calls.append(argv)
        return SimpleNamespace(returncode=17 if str(argv[2]).endswith('check-local-term.py') else 0)
    with patch('sys.argv',['check-server-local','--bin','unused']),patch('subprocess.run',side_effect=run):
        rc=m.main()
    assert rc==17 and len(calls)==2 and str(calls[0][2]).endswith('check-local-safety-live.py') and str(calls[1][2]).endswith('check-local-term.py'),'TERM guard exit or existing safety-first wiring was lost'
    ci=(ROOT/'.github/workflows/ci.yml').read_text()
    for tier in ('native','release'):
        command=f'python3 -I tools/check-server-local --bin target/{tier}/burrowd --rows local-command local-signal local-no-pty-term local-no-pty-term-system local-log'
        assert command in ci,'hosted Linux TERM row is not wired for '+tier
    assert 'run: python3 -I tools/check-server-local --bin target/native/burrowd\n' in ci
    assert 'run: python3 -I tools/check-server-local --bin target/release/burrowd\n' in ci


def main():
    rows=[('local-term-byte-gate',byte_gate),('local-term-start-facts',start_facts),('local-term-deadline',deadline),('local-term-source-boundary',source_boundary),('local-term-verdict',verdict),('local-term-wired',wired)]
    assert [name for name,_ in rows]==CONTRACT['required_rows']
    failed=0
    for name,fn in rows:
        try: fn(); print('PASS '+name,flush=True)
        except Exception as error: failed+=1; print(f'FAIL {name} {type(error).__name__}: {error}',flush=True)
    return failed


if __name__=='__main__': sys.exit(main())
