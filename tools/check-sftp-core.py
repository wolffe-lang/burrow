#!/usr/bin/env python3
"""Black-box stdio rows for the private core, not an SSH/SFTP server oracle.

The native row program performs no requested filesystem operation. OpenSSH's
client must recognise version 3, query limits, then fail on unsupported REALPATH.
Only client binaries and the published protocol specifications are consulted.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import struct
import subprocess
import sys


def u(n):
    return struct.pack('>I', n)


def q(n):
    return struct.pack('>Q', n)


def string(b):
    if isinstance(b, str):
        b = b.encode()
    return u(len(b)) + b


def packet(kind, ident, body=b''):
    b = bytes([kind]) + u(ident) + body
    return u(len(b)) + b


INIT = packet(1, 3)
LIMITS = packet(200, 9, string('limits@openssh.com'))
VERSION = b'\x02' + u(3) + string('limits@openssh.com') + string('1')
LIMIT_REPLY = b'\xc9' + u(9) + q(262144) + q(32768) + q(32768) + q(64)


def frames(b):
    out = []
    while b:
        assert len(b) >= 4, 'partial reply header'
        n = struct.unpack('>I', b[:4])[0]
        assert 5 <= n <= 262140 and n + 4 <= len(b), 'invalid reply length'
        out.append(b[4:4+n])
        b = b[4+n:]
    return out


def status(b, ident, code):
    assert len(b) >= 17 and b[0] == 101, 'not STATUS'
    assert b[1:9] == u(ident) + u(code), 'STATUS id/code'
    n = struct.unpack('>I', b[9:13])[0]
    assert n <= 256 and 13+n+4 == len(b), 'STATUS text length'
    b[13:13+n].decode('utf-8')
    assert b[13+n:] == u(0), 'STATUS language'


class Rows:
    def __init__(self, a):
        self.a = a
        self.out = Path(a.out).resolve()
        self.out.mkdir(parents=True, exist_ok=False)
        self.home = self.out / 'home'
        self.home.mkdir()
        self.env = dict(os.environ, HOME=str(self.home), SHELL='/bin/sh')
        self.count = 0

    def run(self, data):
        self.count += 1
        p = subprocess.run([self.a.probe], input=data, capture_output=True,
                           env=self.env, timeout=15)
        stem = self.out / ('case-%03d' % self.count)
        stem.with_suffix('.in').write_bytes(data)
        stem.with_suffix('.out').write_bytes(p.stdout)
        stem.with_suffix('.err').write_bytes(p.stderr)
        stem.with_suffix('.exit').write_text(str(p.returncode) + '\n')
        return p.returncode, frames(p.stdout)

    def framing(self):
        rc, got = self.run(INIT + LIMITS + packet(222, 0xffffffff, b'opaque'))
        assert rc == 0 and got[:2] == [VERSION, LIMIT_REPLY]
        status(got[2], 0xffffffff, 8)
        for n in range(1, len(INIT)):
            rc, got = self.run(INIT[:n])
            assert rc == 1 and not got, 'truncated frame must fail'
        rc, got = self.run(INIT + packet(222, 4, b'x' * (262140 - 5)))
        assert rc == 0 and got[0] == VERSION and len(got) == 2
        status(got[1], 4, 8)
        for n in (0, 1, 4, 262141, 0xffffffff):
            rc, got = self.run(u(n))
            assert rc == 1 and not got, 'frame bound must fail before body'

    def refusals(self):
        h = string(b'x' * 16)
        p = string('file')
        bodies = {
            3: p + u(10) + u(0), 4: h, 5: h + q(0) + u(32768),
            6: h + q(0) + string(b'x'), 7: p, 8: h, 9: p + u(0),
            10: h + u(0), 11: p, 12: h, 13: p, 14: p + u(0),
            15: p, 16: string(''), 17: p, 18: p + string('other'),
            19: p, 20: p + string('other'),
        }
        requests = b''.join(packet(t, 30-t, b) for t, b in bodies.items())
        rc, got = self.run(INIT + requests + LIMITS)
        assert rc == 0 and got[0] == VERSION and got[-1] == LIMIT_REPLY
        assert len(got) == len(bodies) + 2
        for answer, t in zip(got[1:-1], bodies):
            status(answer, 30-t, 8)
        rc, got = self.run(INIT + packet(200, 3, string('unknown@example.invalid') + b'opaque'))
        assert rc == 0
        status(got[1], 3, 8)

    def malformed(self):
        cases = [packet(17, 1), packet(200, 1),
                 packet(200, 1, string('limits@openssh.com') + b'x'),
                 packet(17, 1, string('file') + b'x')]
        cases += [packet(t, 1) for t in (101, 102, 103, 104, 105, 201)]
        for request in cases:
            rc, got = self.run(INIT + request + LIMITS)
            assert rc == 1 and len(got) == 2
            status(got[1], 1, 5)
        for data in (packet(1, 2), packet(17, 3),
                     packet(1, 3, string('orphan')), INIT + INIT):
            rc, got = self.run(data)
            assert rc == 1 and len(got) <= 1
        rc, got = self.run(packet(1, 0xffffffff, string('unknown') + string(b'\xff')) + LIMITS)
        assert rc == 0 and got == [VERSION, LIMIT_REPLY], 'unknown INIT values stay opaque'

    def bounds(self):
        requests = [packet(17, 2, string(b'x' * 4097)),
                    packet(17, 2, string(b'bad\x00path')),
                    packet(17, 2, string(b'bad\xffpath')),
                    packet(5, 2, string(b'h' * 257) + q(0) + u(1)),
                    packet(6, 2, string(b'h') + q(0) + string(b'x' * 32769)),
                    packet(5, 2, string(b'h') + q(1 << 63) + u(1)),
                    packet(3, 2, string('f') + u(64) + u(0)),
                    packet(3, 2, string('f') + u(16) + u(0)),
                    packet(9, 2, string('f') + u(0x80000000) + u(129)),
                    packet(5, 2, string(b'h') + q((1 << 63) - 1) + u(2)),
                    packet(6, 2, string(b'h') + q((1 << 63) - 1) + string(b'xx')),
                    packet(9, 2, string('f') + u(1) + q(1 << 63)),
                    packet(3, 2, string('f') + u(25) + u(0))]
        for request in requests:
            rc, got = self.run(INIT + request + LIMITS)
            assert rc == 0 and len(got) == 3 and got[-1] == LIMIT_REPLY
            status(got[1], 2, 4)

    def attributes(self):
        for flags in range(16):
            b = u(flags)
            for bit, value in ((1, q(7)), (2, u(1)+u(2)), (4, u(0o751)), (8, u(3)+u(4))):
                if flags & bit:
                    b += value
            rc, got = self.run(INIT + packet(9, flags, string('f') + b))
            assert rc == 0
            status(got[1], flags, 8)
        for b in (u(16), u(1), u(0x80000000) + u(1) + string('orphan')):
            rc, got = self.run(INIT + packet(9, 4, string('f') + b))
            assert rc == 1
            status(got[1], 4, 5)
        b = u(0x80000000) + u(1) + string('unknown') + string('opaque')
        rc, got = self.run(INIT + packet(9, 4, string('f') + b))
        assert rc == 0
        status(got[1], 4, 8)

    def openssh(self):
        p = subprocess.run([self.a.client, '-vvv', '-D', self.a.probe, '-b', '/dev/null'],
                           stdin=subprocess.DEVNULL, capture_output=True,
                           env=self.env, timeout=15)
        (self.out / 'openssh.out').write_bytes(p.stdout)
        (self.out / 'openssh.err').write_bytes(p.stderr)
        (self.out / 'openssh.exit').write_text(str(p.returncode) + '\n')
        text = p.stderr.decode('utf-8', 'replace')
        assert 'Remote version: 3' in text, 'client must recognise negotiated v3'
        assert 'limits@openssh.com' in text, 'client must recognise limits advertisement'
        assert p.returncode != 0 and 'Operation unsupported' in text, 'REALPATH must be refused'


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--probe', required=True)
    p.add_argument('--client', required=True)
    p.add_argument('--out', required=True)
    a = p.parse_args()
    a.probe = str(Path(a.probe).resolve(strict=True))
    a.client = str(Path(a.client).resolve(strict=True))
    rows = Rows(a)
    failed = 0
    for name, test in [('sftp-stdio-framing', rows.framing),
                       ('sftp-stdio-refusals', rows.refusals),
                       ('sftp-stdio-malformed', rows.malformed),
                       ('sftp-stdio-bounds', rows.bounds),
                       ('sftp-stdio-attributes', rows.attributes),
                       ('sftp-openssh-client', rows.openssh)]:
        try:
            test()
        except (AssertionError, OSError, subprocess.SubprocessError, struct.error) as e:
            print('FAIL %s %s' % (name, e), flush=True)
            failed += 1
        else:
            print('PASS ' + name, flush=True)
    identity = {path: hashlib.sha256(Path(path).read_bytes()).hexdigest()
                for path in (a.probe, a.client)}
    (rows.out / 'identity.json').write_text(json.dumps(identity, indent=2) + '\n')
    return 1 if failed else 0


if __name__ == '__main__':
    sys.exit(main())
