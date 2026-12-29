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
sys.path.insert(0, str(ROOT / 'tools'))
import fakeserver  # noqa: E402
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
def refusing_port():
    """A loopback port that answers a connection with a reset."""
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as reserved:
        reserved.bind(('127.0.0.1', 0))
        port = reserved.getsockname()[1]
        if sys.platform == 'darwin':
            # macOS drops a SYN for a port that is bound and not listening.
            reserved.close()
        # Elsewhere the port stays bound, so no unrelated service can pick it.
        yield port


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


class SlowServer(fakeserver.FakeServer):
    """The scripted server, holding its answer to each `slow` message type."""
    def __init__(self, script, slow, **kw):
        super().__init__(script, **kw)
        self.slow = slow
        self.held = []

    def run(self, w):
        plain = w.send

        def send(payload):
            if payload[0] in self.slow:
                self.held.append(payload[0])
                time.sleep(self.slow[payload[0]])
            plain(payload)
        w.send = send
        super().run(w)


class Peer:
    """Supply only SSH identification bytes; never start authentication."""
    def __init__(self, s, parts, hold=WATCH + 1):
        self.s = s
        self.hold = hold
        self.gave_up = None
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
                until = self.accepted + self.hold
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
            self.gave_up = time.monotonic()
            raise Refused('owned peer did not observe client closure')
        except BaseException as e:
            self.failure = e


class Rows:
    def __init__(self, binary, root, shim, ssh=None):
        self.ssh = ssh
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
        self.timeout(result, re.compile(rb'(?m)^burrow: connect to host deadline-stall\.invalid port 33491: Connection timed out\r\n'
                                        rb'burrow: timeout: name lookup of deadline-stall\.invalid\n\Z'))

    def tcp_timeout(self):
        with full_queue() as port:
            if self.shim is None:
                # No event log here: the calibrated queue alone holds the connection.
                self.timeout(self.evaluate('tcp-timeout', '127.0.0.1', port),
                             re.compile(fr'connect to host 127\.0\.0\.1 port {port}: Connection timed out\r?\n'.encode()))
                return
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
        with refusing_port() as port:
            elapsed, rc, watched, out, err, _ = self.evaluate('immediate-refusal', '127.0.0.1', port)
        need(not watched and elapsed < .75 and rc == 255 and not out, 'immediate refusal did not finish promptly as 255')
        need(b'Connection refused' in err and b'burrow: connect_refused:' in err and not TIMEOUT.search(err), 'immediate refusal changed category')

    def interrupt_case(self, case, host, port, phase, peer=None):
        """Ctrl+C once `phase` is entered: an event of the shim, or what `peer` has received."""
        argv, env, work, events = self.inputs(case, host, port, 8, peer is None)
        master, slave = pty.openpty()
        original = termios.tcgetattr(master)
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
                if peer is not None:
                    line, _, rest = bytes(peer.received).partition(b'\r\n')
                    # KEXINIT is the first packet: length, padding length, type 20.
                    return line.startswith(b'SSH-2.0-') and (phase == 'identification' or rest[5:6] == b'\x14')
                return events.is_file() and any(x.startswith(phase + ' ') for x in events.read_text().splitlines())
            if not wait_until(entered, time.monotonic() + 2):
                raise Refused(f'{case}: no observed {phase} entry')
            if os.tcgetpgrp(master) != pid or os.getpgid(pid) != pid:
                raise Refused(f'{case}: child is not the PTY foreground owner')
            t0 = time.monotonic()
            os.write(master, b'\x03')
            output = bytearray()

            def drain():
                while len(output) < 4096 and select.select([master], [], [], 0)[0]:
                    try:
                        piece = os.read(master, 4096 - len(output))
                    except OSError as exc:
                        if exc.errno != errno.EIO:
                            raise
                        return
                    if not piece:
                        return
                    output.extend(piece)

            def status():
                # macOS holds an exiting process until its terminal output is read.
                drain()
                got, value = os.waitpid(pid, os.WNOHANG)
                return (got, value) if got else None
            result = wait_until(status, t0 + 1.2)
            elapsed = time.monotonic() - t0
            if result:
                reaped = True
                code = os.waitstatus_to_exitcode(result[1])
            drain()
            # The master, because macOS revokes the slave with its session.
            after = termios.tcgetattr(master)
            try:
                foreground = os.tcgetpgrp(master)
            except OSError as exc:
                if exc.errno not in (errno.ENOTTY, errno.EIO):
                    raise
                foreground = 0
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

    def slow_server(self, case, slow, *extra, script=None, stage='session'):
        """A complete login against the scripted server, `slow` answers held past the limit."""
        def session(s, w):
            time.sleep(LIMIT + .5)
            w.send(s.to_client(94, fakeserver.string(b'after-deadline\n')))
            s.finish(w, 7)

        work = self.root / case
        work.mkdir()
        key = work / 'id'
        subprocess.run([str(self.binary.parent / 'burrow-keygen'), '-q', '-t', 'ed25519', '-N', '', '-f', str(key)],
                       check=True, stdin=subprocess.DEVNULL, capture_output=True, timeout=10)
        with SlowServer(script or session, slow, stage=stage) as server:
            known = work / 'known_hosts'
            known.write_text(server.host_line())
            argv = [str(self.binary), '-F', 'none', '-T', '-p', str(server.port), '-l', 'timeout-row', '-i', str(key),
                    '-o', f'UserKnownHostsFile={known}', '-o', 'GlobalKnownHostsFile=none',
                    '-o', 'ConnectTimeout=1', *extra, '127.0.0.1', 'true']
            env = dict(PATH='/usr/bin:/bin', HOME=str(self.home), TMPDIR=str(work), SHELL='/bin/sh', LC_ALL='C')
            start = time.monotonic()
            r = subprocess.run(argv, cwd=work, env=env, stdin=subprocess.DEVNULL, capture_output=True, timeout=30)
            elapsed = time.monotonic() - start
        print(f'OBSERVE {case} elapsed={elapsed:.3f} exit={r.returncode} held={server.held} stdout={r.stdout!r} '
              f'stderr={r.stderr[-300:]!r} server={server.record["error"]}', flush=True)
        return elapsed, r, server

    def slow_login(self):
        # 6 SERVICE_ACCEPT, 52 USERAUTH_SUCCESS, 91 OPEN_CONFIRMATION: each
        # comes later than the whole limit, after the first key exchange.
        elapsed, r, server = self.slow_server('slow-login', {6: 1.4, 52: 1.4, 91: 1.4})
        need(server.held == [6, 52, 91], f'the server did not hold all three answers: {server.held}')
        need(r.returncode == 7 and r.stdout == b'after-deadline\n' and not r.stderr and elapsed >= 5.5,
             'ConnectTimeout ended a wait after the first key exchange')

    def slow_rekey(self):
        done = []

        def script(s, w):
            w.s.settimeout(20)
            while True:
                p = w.recv()
                if p[0] == 192:
                    w.send(bytes([193]) + p[1:])
                elif p[0] == 20:
                    time.sleep(LIMIT + .5)
                    s.rekex(w, p)
                    done.append(p[0])
                elif p[0] == 50:
                    w.send(bytes([51]) + fakeserver.string(b'publickey') + b'\x00')
                    return

        _, r, server = self.slow_server('slow-rekey', {}, '-o', 'RekeyLimit=16K', '--test-preauth',
                                        '--test-traffic=24K', script=script, stage='auth')
        need(done, f'no slow re-exchange completed: {r.stderr!r}')
        need(not TIMEOUT.search(r.stderr) and not server.record['error'], 'ConnectTimeout ended a later re-exchange')

    def scoped_address(self):
        """An IPv6 address with a numeric scope dials with and without the option."""
        with socket.socket(socket.AF_INET6, socket.SOCK_STREAM) as s:
            try:
                s.bind(('::1', 0))
            except OSError as exc:
                raise Refused(f'no IPv6 loopback: {exc}') from exc
            s.listen(4)
            port = s.getsockname()[1]
            scope = socket.if_nametoindex('lo' if sys.platform == 'linux' else 'lo0')
            for seconds in (0, 1):
                peer = Peer(s, ((0, b'not-ssh\r\n' * 2), (.05, b'SSH-1.0-old\r\n')))
                task = threading.Thread(target=peer.serve, daemon=True)
                task.start()
                argv, env, work, _ = self.inputs(f'scoped-address-{seconds}', f'::1%{scope}', port, seconds)
                r = subprocess.run(argv, cwd=work, env=env, stdin=subprocess.DEVNULL, capture_output=True, timeout=10)
                print(f'OBSERVE scoped-address ConnectTimeout={seconds} exit={r.returncode} stderr={r.stderr!r} '
                      f'reached={peer.accepted is not None}', flush=True)
                if not peer.accepted:
                    # Free the listener for the next pass: the peer thread is still in accept.
                    socket.create_connection(('::1', port), 2).close()
                task.join(WATCH + 2)
                need(b'connect to host' not in r.stderr, f'a scoped address does not connect with ConnectTimeout={seconds}')

    def both(self, case, host, port, peer_parts=None, listening=None, inject=False, hold=WATCH + 1):
        """The pinned ssh, then burrow, with one argument list: (exit, stderr, seconds, ended by the peer) each."""
        if self.ssh is None:
            raise Refused('no pinned ssh was given')
        got = []
        for side, program in (('ssh', self.ssh), ('burrow', self.binary)):
            argv, env, work, _ = self.inputs(f'{case}-{side}', host, port, 1, inject)
            argv[0] = str(program)
            peer = task = None
            if listening is not None:
                peer = Peer(listening, peer_parts, hold)
                task = threading.Thread(target=peer.serve, daemon=True)
                task.start()
            start = time.monotonic()
            r = subprocess.run(argv, cwd=work, env=env, stdin=subprocess.DEVNULL, capture_output=True, timeout=20)
            elapsed = time.monotonic() - start
            if task:
                task.join(hold + WATCH)
                if task.is_alive() or not peer.accepted:
                    raise Refused(f'{case}: owned peer incomplete for {side}: {peer.failure!r}')
            waited_out = peer is not None and peer.gave_up is not None
            print(f'BYTES {case} side={side} exit={r.returncode} elapsed={elapsed:.3f} '
                  f'peer_ended_it={str(waited_out).lower()} stdout={r.stdout.hex()} stderr={r.stderr.hex()}', flush=True)
            need(r.returncode == 255 and not r.stdout, f'{side} did not refuse')
            got.append((r.stderr, elapsed, waited_out))
        return got

    def same_line(self, case, port, phrase, tag):
        (ssh, _, _), (burrow, _, _) = self.both(case, '127.0.0.1', port)
        where = f'connect to host 127.0.0.1 port {port}'
        need(ssh == f'ssh: {where}: {phrase}\r\n'.encode(), 'the pinned ssh printed something else')
        # The same line under burrow's own name, then the line that names the refusal.
        need(burrow == ssh.replace(b'ssh: ', b'burrow: ', 1) + f'burrow: {tag}: {where}\n'.encode(),
             "burrow's line differs from the pinned ssh's")

    def ssh_refused(self):
        with refusing_port() as port:
            self.same_line('ssh-refused', port, 'Connection refused', 'connect_refused')

    def ssh_connect(self):
        with full_queue() as port:
            self.same_line('ssh-connect', port, 'Connection timed out', 'timeout')

    def ssh_banner(self):
        with listener() as (s, port):
            (ssh, a, _), (burrow, b, _) = self.both('ssh-banner', '127.0.0.1', port, (), s)
        phrase = b'Connection timed out during banner exchange'
        need(ssh == phrase + f'\r\nConnection to 127.0.0.1 port {port} timed out\r\n'.encode(),
             'the pinned ssh printed something else')
        # On purpose: once connected, every burrow failure is one line that starts with its name.
        need(burrow == b'burrow: timeout: ' + phrase + b'\n', "burrow lost the pinned ssh's phrase")
        need(max(a, b) <= LATE, 'a client passed the limit')

    def ssh_exchange(self):
        """The pinned ssh 10.0p2 keeps waiting in the key exchange; its manual says the limit covers it."""
        with listener() as (s, port):
            (ssh, a, ssh_waited), (burrow, b, burrow_waited) = self.both(
                'ssh-exchange', '127.0.0.1', port, ((.35, b'SSH-2.0-timeout-fixture\r\n'),), s, hold=6)
        need(ssh_waited and a >= 5.9 and b'timed out' not in ssh, 'the pinned ssh ended the key exchange by itself')
        need(not burrow_waited and LIMIT - .12 <= b <= LATE and
             burrow == b'burrow: timeout: Connection timed out during the initial key exchange\n',
             'burrow did not end the key exchange at its limit')

    def ssh_lookup(self):
        """The pinned ssh waits for the resolver (4 s here) whatever the limit."""
        (ssh, a, _), (_, b, _) = self.both('ssh-lookup', 'deadline-stall.invalid', 33491, inject=True)
        need(a >= 3.9 and b'Could not resolve hostname' in ssh, 'the pinned ssh limited the name lookup')
        need(LIMIT - .12 <= b <= LATE, 'burrow did not end the name lookup at its limit')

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

    def ctrl_c_handshake(self):
        for phase, parts in (('identification', ()), ('exchange', ((0, b'SSH-2.0-timeout-fixture\r\n'),))):
            with listener() as (s, port):
                peer = Peer(s, parts)
                task = threading.Thread(target=peer.serve, daemon=True)
                task.start()
                try:
                    self.interrupt_case(f'ctrl-c-{phase}', '127.0.0.1', port, phase, peer)
                finally:
                    task.join(WATCH + 1.5)


CASES = ('immediate-refusal', 'dns-timeout', 'tcp-timeout', 'ordered-budget',
         'silent-identification', 'trickle-identification', 'initial-exchange', 'ctrl-c',
         'ctrl-c-handshake', 'slow-login', 'slow-rekey', 'scoped-address')
SSH_CASES = ('ssh-refused', 'ssh-connect', 'ssh-banner', 'ssh-exchange', 'ssh-lookup')
ALL = (*CASES, *SSH_CASES, 'delayed-command')


def main():
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument('--bin', required=True, type=Path)
    cli.add_argument('--work', required=True, type=Path)
    cli.add_argument('--resolver-shim', type=Path)
    cli.add_argument('--ssh', type=Path, help='the pinned ssh: adds the rows that compare its bytes')
    cli.add_argument('--case', action='append', choices=ALL)
    args = cli.parse_args()
    root = args.work.resolve(strict=True)
    binary = args.bin.resolve(strict=True)
    shim = args.resolver_shim.resolve(strict=True) if args.resolver_shim else None
    ssh = args.ssh.resolve(strict=True) if args.ssh else None
    cases = args.case or (CASES + SSH_CASES if ssh else CASES)
    failures, refused = [], []
    with tempfile.TemporaryDirectory(dir=root, prefix='connect-timeout-') as tmp:
        rows = Rows(binary, Path(tmp), shim, ssh)
        for name in cases:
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
    print(f'CONNECT-TIMEOUT rows={len(cases)} failed={",".join(failures) or "none"} refused={",".join(refused) or "none"}', flush=True)
    return 75 if refused else int(bool(failures))


if __name__ == '__main__':
    sys.exit(main())
