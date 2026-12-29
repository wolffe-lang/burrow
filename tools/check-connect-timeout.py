#!/usr/bin/env python3
"""Loopback-only ConnectTimeout observations. No host networking changes."""
import argparse
import contextlib
import errno
import fcntl
import importlib.machinery
import importlib.util
import os
from pathlib import Path
import pty
import re
import select
import signal
import socket
import subprocess
import sys
import tempfile
import termios
import threading
import time

ROOT = Path(__file__).resolve().parent.parent
LIMIT = 1.0
LATE = 1.28
WATCH = 2.8
TIMEOUT = re.compile(rb'(?im)^burrow: timeout:')


class Refused(Exception):
    pass


def need(test, message):
    if not test:
        raise AssertionError(message)


def wait_until(check, deadline):
    while time.monotonic() < deadline:
        result = check()
        if result:
            return result
        time.sleep(.01)
    return None


@contextlib.contextmanager
def listener(backlog=4):
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(('127.0.0.1', 0))
        s.listen(backlog)
        yield s, s.getsockname()[1]


@contextlib.contextmanager
def full_queue():
    with listener(1) as (s, port), contextlib.ExitStack() as stack:
        filled = 0
        for _ in range(8):
            attempt = stack.enter_context(socket.socket(socket.AF_INET, socket.SOCK_STREAM))
            attempt.setblocking(False)
            rc = attempt.connect_ex(('127.0.0.1', port))
            if rc not in (0, errno.EINPROGRESS, errno.EWOULDBLOCK):
                raise Refused(f'calibration connect error {rc}')
            if not select.select([], [attempt], [attempt], .18)[1]:
                if select.select([], [attempt], [attempt], .18)[1] or attempt.getsockopt(socket.SOL_SOCKET, socket.SO_ERROR):
                    raise Refused('extra loopback connection did not stay pending')
                print(f'OBSERVE full loopback backlog port={port} successful_fill={filled} pending_control=yes', flush=True)
                yield port
                return
            if attempt.getsockopt(socket.SOL_SOCKET, socket.SO_ERROR):
                raise Refused('a queue fill connection was refused')
            filled += 1
        raise Refused('the bounded loopback queue did not saturate')


class Peer:
    """Supply only SSH identification bytes; never start authentication."""
    def __init__(self, s, parts):
        self.s = s
        self.parts = parts
        self.accepted = self.closed = None
        self.written = 0
        self.received = bytearray()
        self.failure = None

    def serve(self):
        try:
            self.s.settimeout(WATCH + 1)
            conn, _ = self.s.accept()
            with conn:
                self.accepted = time.monotonic()
                conn.setblocking(False)
                scheduled = list(self.parts)
                until = self.accepted + WATCH + 1
                while time.monotonic() < until:
                    t = time.monotonic()
                    if scheduled and t >= self.accepted + scheduled[0][0]:
                        data = scheduled.pop(0)[1]
                        try:
                            self.written += conn.send(data)
                        except (BrokenPipeError, ConnectionResetError):
                            self.closed = time.monotonic()
                            return
                    if select.select([conn], [], [], .01)[0]:
                        try:
                            data = conn.recv(4096)
                        except ConnectionResetError:
                            data = b''
                        if not data:
                            self.closed = time.monotonic()
                            return
                        self.received.extend(data)
            raise Refused('owned peer did not observe client closure')
        except BaseException as e:
            self.failure = e


class Rows:
    def __init__(self, binary, root, shim):
        self.binary = binary
        self.root = root
        self.shim = shim
        self.home = root / 'home'
        self.home.mkdir(mode=0o700)

    def inputs(self, case, host, port, seconds, inject=False):
        work = self.root / case
        work.mkdir()
        events = work / 'events.log'
        env = dict(PATH='/usr/bin:/bin', HOME=str(self.home), TMPDIR=str(work), SHELL='/bin/sh',
                   LC_ALL='C', USER='timeout-row', LOGNAME='timeout-row')
        if inject:
            if self.shim is None:
                raise Refused('test resolver interposition is not available')
            env.update(LD_PRELOAD=str(self.shim), BURROW_DEADLINE_PORT=str(port),
                       BURROW_DEADLINE_EVENTS=str(events))
        argv = [str(self.binary), '-F', 'none', '-T', '-l', 'timeout-row', '-p', str(port),
                '-o', 'IdentitiesOnly=yes', '-o', 'UserKnownHostsFile=none',
                '-o', 'GlobalKnownHostsFile=none', '-o', f'ConnectTimeout={seconds}', host, 'true']
        return argv, env, work, events

    def evaluate(self, case, host, port, inject=False):
        argv, env, work, events = self.inputs(case, host, port, 1, inject)
        start = time.monotonic()
        with subprocess.Popen(argv, cwd=work, env=env, stdin=subprocess.DEVNULL,
                              stdout=subprocess.PIPE, stderr=subprocess.PIPE) as child:
            try:
                out, err = child.communicate(timeout=WATCH)
                elapsed = time.monotonic() - start
                watched = False
            except subprocess.TimeoutExpired:
                elapsed = time.monotonic() - start
                child.kill()  # Only this direct child, unreaped and started here.
                out, err = child.communicate(timeout=2)
                watched = True
        observed = events.read_text().splitlines() if events.is_file() else []
        print(f'OBSERVE {case} elapsed={elapsed:.3f} exit={child.returncode} watchdog={str(watched).lower()} '
              f'stdout={out[:100]!r} stderr={err[:400]!r} events={observed!r}', flush=True)
        return elapsed, child.returncode, watched, out, err, observed

    @staticmethod
    def timeout(result, diagnostic):
        elapsed, rc, watched, out, err, _ = result
        need(not watched and LIMIT - .12 <= elapsed <= LATE, 'client did not exit at the one-second absolute end')
        need(rc == 255 and not out and TIMEOUT.search(err), 'missing named timeout/255 or unexpected stdout')
        need(diagnostic.search(err), 'missing phase detail')

    def dns_timeout(self):
        result = self.evaluate('dns-timeout', 'deadline-stall.invalid', 33491, inject=True)
        if not any(x.startswith('resolve stall ') for x in result[-1]):
            raise Refused('client did not enter the stalled resolver')
        self.timeout(result, re.compile(rb'connect to host deadline-stall\.invalid port 33491: Connection timed out\r?\n'))

    def tcp_timeout(self):
        with full_queue() as port:
            result = self.evaluate('tcp-timeout', 'deadline-backlog.invalid', port, inject=True)
            events = [line.rsplit(' ', 1)[0] for line in result[-1]]
            if events[:2] != ['resolve backlog', 'connect 127.0.0.1']:
                raise Refused(f'client never attempted the calibrated pending connection: {events}')
            need(events == ['resolve backlog', 'connect 127.0.0.1'], 'client tried another address after its shared budget was exhausted')
            self.timeout(result, re.compile(fr'connect to host deadline-backlog\.invalid port {port}: Connection timed out\r?\n'.encode()))

    def peer_case(self, name, host, parts, phase, inject=False):
        with listener() as (s, port):
            peer = Peer(s, parts)
            task = threading.Thread(target=peer.serve, daemon=True)
            task.start()
            try:
                result = self.evaluate(name, host, port, inject)
            finally:
                task.join(WATCH + 1.5)
            if task.is_alive() or peer.failure or not peer.accepted or not peer.closed:
                raise Refused(f'owned peer incomplete: {peer.failure!r}')
            need(peer.received.startswith(b'SSH-2.0-'), 'peer did not receive the client identification')
            if inject:
                events = [line.rsplit(' ', 1)[0] for line in result[-1]]
                address_order = [name for name in events if not name.startswith('close ')]
                if address_order != ['resolve ordered', 'connect 127.0.0.2', 'connect 127.0.0.1']:
                    raise Refused(f'ordered DNS fixture did not drive both candidates: {events}')
                need(events == ['resolve ordered', 'connect 127.0.0.2', 'close 127.0.0.2', 'connect 127.0.0.1'],
                     f'failed descriptor must close exactly once before the next attempt: {events}')
            self.timeout(result, phase)

    def ordered_budget(self):
        self.peer_case('ordered-budget', 'deadline-order.invalid', (),
                       re.compile(rb'(?i)(identification|banner exchange)'), inject=True)

    def silent_identification(self):
        self.peer_case('silent-identification', '127.0.0.1', (), re.compile(rb'(?i)(identification|banner exchange)'))

    def trickle_identification(self):
        self.peer_case('trickle-identification', '127.0.0.1', ((.32, b'SSH-'), (.67, b'2.0-'), (1.10, b'partial')),
                       re.compile(rb'(?i)(identification|banner exchange)'))

    def initial_exchange(self):
        self.peer_case('initial-exchange', '127.0.0.1', ((.70, b'SSH-2.0-timeout-fixture\r\n'),),
                       re.compile(rb'(?i)(initial key exchange|key exchange|kex)'))

    def immediate_refusal(self):
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as reserved:
            # Bound but not listening. No unrelated service can pick this port.
            reserved.bind(('127.0.0.1', 0))
            port = reserved.getsockname()[1]
            elapsed, rc, watched, out, err, _ = self.evaluate('immediate-refusal', '127.0.0.1', port)
        need(not watched and elapsed < .75 and rc == 255 and not out, 'immediate refusal did not finish promptly as 255')
        need(b'Connection refused' in err and b'burrow: connect_refused:' in err and not TIMEOUT.search(err), 'immediate refusal changed category')

    def interrupt_case(self, case, host, port, phase):
        argv, env, work, events = self.inputs(case, host, port, 8, True)
        master, slave = pty.openpty()
        original = termios.tcgetattr(slave)
        if not original[3] & termios.ISIG or original[6][termios.VINTR] != b'\x03':
            os.close(master); os.close(slave)
            raise Refused('PTY does not generate SIGINT from byte 0x03')
        pid = os.fork()
        if pid == 0:
            try:
                os.close(master)
                os.setsid()
                fcntl.ioctl(slave, termios.TIOCSCTTY, 0)
                os.tcsetpgrp(slave, os.getpgrp())
                signal.signal(signal.SIGINT, signal.SIG_DFL)
                for fd in (0, 1, 2):
                    os.dup2(slave, fd)
                if slave > 2:
                    os.close(slave)
                os.chdir(work)
                os.execve(argv[0], argv, env)
            except BaseException:
                os._exit(93)
        reaped = False
        code = None
        try:
            def entered():
                return events.is_file() and any(x.startswith(phase + ' ') for x in events.read_text().splitlines())
            if not wait_until(entered, time.monotonic() + 2):
                raise Refused(f'{case}: no observed {phase} entry')
            if os.tcgetpgrp(master) != pid or os.getpgid(pid) != pid:
                raise Refused(f'{case}: child is not the PTY foreground owner')
            t0 = time.monotonic()
            os.write(master, b'\x03')
            def status():
                got, value = os.waitpid(pid, os.WNOHANG)
                return (got, value) if got else None
            result = wait_until(status, t0 + 1.2)
            elapsed = time.monotonic() - t0
            if result:
                reaped = True
                code = os.waitstatus_to_exitcode(result[1])
            after = termios.tcgetattr(slave)
            try:
                foreground = os.tcgetpgrp(master)
            except OSError as exc:
                if exc.errno not in (errno.ENOTTY, errno.EIO):
                    raise
                foreground = 0
            output = bytearray()
            while len(output) < 4096 and select.select([master], [], [], 0)[0]:
                try:
                    piece = os.read(master, 4096 - len(output))
                except OSError as exc:
                    if exc.errno != errno.EIO:
                        raise
                    break
                if not piece:
                    break
                output.extend(piece)
            print(f'OBSERVE {case} phase={phase} elapsed={elapsed:.3f} exit={code} restored={after == original} foreground_released={foreground == 0} output={bytes(output)!r}', flush=True)
            need(code == -signal.SIGINT and elapsed <= .75 and after == original and foreground == 0 and not TIMEOUT.search(output),
                 f'{case}: Ctrl+C did not promptly interrupt and preserve the terminal')
        finally:
            if not reaped:
                try:
                    os.kill(pid, signal.SIGKILL)  # This direct child only.
                except ProcessLookupError:
                    pass
                os.waitpid(pid, 0)
            os.close(slave)
            os.close(master)

    def delayed_command(self):
        if os.geteuid() == 0:
            raise Refused('successful ordinary-account control needs an unprivileged fixture account')
        helper = ROOT / 'tools/check-server-local'
        loader = importlib.machinery.SourceFileLoader('deadline_local_server', str(helper))
        spec = importlib.util.spec_from_loader(loader.name, loader)
        module = importlib.util.module_from_spec(spec)
        loader.exec_module(module)
        module.WORK = self.root / 'delayed-command'
        module.WORK.mkdir()
        # Reuse the repository's real loopback server and its strict key files.
        try:
            fixture = module.Local(self.binary.parent)
        except module.Fail as exc:
            raise Refused(f'ordinary-account server fixture: {exc}') from exc
        try:
            argv = [str(self.binary), *fixture.files(), '-T', '-o', 'ConnectTimeout=1',
                    '-p', str(fixture.port), '-l', fixture.user, '127.0.0.1',
                    "sleep 2; printf 'after-deadline\\n'"]
            start = time.monotonic()
            rc, out, err = module.run(argv, env=fixture.env(), timeout=8)
            elapsed = time.monotonic() - start
        finally:
            fixture.stop()
        print(f'OBSERVE delayed-command elapsed={elapsed:.3f} exit={rc} stdout={out!r} stderr={err[:400]!r}', flush=True)
        need(elapsed >= 2 and rc == 0 and out == b'after-deadline\n' and not err,
             'a successful initial exchange did not disarm the overall budget before the command')

    def ctrl_c(self):
        self.interrupt_case('ctrl-c-resolution', 'deadline-stall.invalid', 33491, 'resolve stall')
        with full_queue() as port:
            self.interrupt_case('ctrl-c-connect', '127.0.0.1', port, 'connect 127.0.0.1')


CASES = ('immediate-refusal', 'dns-timeout', 'tcp-timeout', 'ordered-budget',
         'silent-identification', 'trickle-identification', 'initial-exchange', 'ctrl-c')
ALL = (*CASES, 'delayed-command')


def main():
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument('--bin', required=True, type=Path)
    cli.add_argument('--work', required=True, type=Path)
    cli.add_argument('--resolver-shim', type=Path)
    cli.add_argument('--case', action='append', choices=ALL)
    args = cli.parse_args()
    root = args.work.resolve(strict=True)
    binary = args.bin.resolve(strict=True)
    shim = args.resolver_shim.resolve(strict=True) if args.resolver_shim else None
    failures, refused = [], []
    with tempfile.TemporaryDirectory(dir=root, prefix='connect-timeout-') as tmp:
        rows = Rows(binary, Path(tmp), shim)
        for name in args.case or CASES:
            try:
                getattr(rows, name.replace('-', '_'))()
            except AssertionError as exc:
                failures.append(name)
                print(f'FAIL {name}: {exc}', flush=True)
            except (OSError, Refused, subprocess.SubprocessError) as exc:
                refused.append(name)
                print(f'REFUSED {name}: {exc}', flush=True)
            else:
                print(f'PASS {name}', flush=True)
    print(f'CONNECT-TIMEOUT rows={(len(args.case) if args.case else len(CASES))} failed={",".join(failures) or "none"} refused={",".join(refused) or "none"}', flush=True)
    return 75 if refused else int(bool(failures))


if __name__ == '__main__':
    sys.exit(main())
