#!/usr/bin/env python3
"""ci/oracle-inputs-test.py: the oracle image's inputs (python3 only): every
.deb it installs, by digest, from more than one source, and an image built
with no network at all.

ci/oracle-inputs fetches the files ci/oracle-inputs.lock names into
ci/inputs/debs/, trying for each: the files already there (the Actions
cache), the archive's pool, Launchpad's librarian, then the lock's URI
(Ubuntu's snapshot archive). A file is taken only when its size and SHA512
are the lock's. ci/oracle.Containerfile installs those files and nothing
else; tools/oracle-image fetches them before a build, builds with no network
and holds the image to ci/packages.txt (ci/oracle-image-test.py's rows). These
rows run the fetcher against a stand-in HTTP server (nothing leaves the
machine):

  warm        every file already present: no request at all
  no-snapshot the snapshot refuses, another source serves: the set completes
  pool-only   the librarian and the snapshot refuse, the pool serves
  none        every source refuses: FETCH-FAILURE naming the file and every
              source tried, exit 75, within the bounds
  pool-first  the archive's pool is asked first: it holds every version
              still current and is mirrored apart from the other two; a
              source that answers that it has no such file is not failing
  wrong-bytes a source serving other bytes is refused, the next one used
  skip        a source that fails two files in a row is asked last after
              that, so it costs nothing while another source gives, and is
              still asked for a file no other source gives
  budget      a set that outruns its budget ends in FETCH-FAILURE, exit 75
  stall       a source that never answers is ended at the per-file bound
  rounds      a file every source has failed is asked for again, source by
              source, while its own bound has room, and a later round's
              answer is taken; a source that said it does not hold the file
              is not asked again; no round outlasts the file's bound or the
              set's budget, and a later round's try is cut to the time the
              file has left; a file every source says it does not hold ends
              after one round
  lock        the lock's lines are `SET URI FILE SIZE SHA512:HEX`, one line a
              package, each from the recipe's snapshot (burrow-oracle.toml's
              apt_snapshot) but the one version the build day's live archive
              let in, ca-certificates, from the build day's snapshot
  declared    every locked file is a package of ci/packages.txt, the image's
              whole declared package set, at the version it names
  offline     the recipe fetches nothing and installs only the locked files;
              tools/oracle-image builds with no network and fetches first
  wiring      CI restores the inputs by the lock's digest before the image
              step when no image is restored, and keeps a completed set after
              it; the image step's limit covers the fetch's budget
"""
import hashlib
import http.server
import os
import re
import shutil
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
FETCH = ROOT / 'ci' / 'oracle-inputs'
SNAP = '20261101T000000Z'


class Source:
    """A stand-in for one source: serves `files` (pool name -> bytes) at /<prefix>/...,
    or refuses (status), or stalls."""

    def __init__(self, case, files=None, status=200, stall=False, wrong=False, fail_first=0, stall_after=None):
        self.hits = 0
        files = files or {}
        me = self

        class Handler(http.server.BaseHTTPRequestHandler):
            def do_GET(self):
                me.hits += 1
                if me.hits <= fail_first:
                    self.send_response(503)
                    self.end_headers()
                    return
                if stall or (stall_after is not None and me.hits > stall_after):
                    time.sleep(30)
                    return
                name = self.path.rsplit('/', 1)[-1]
                body = files.get(name)
                if status != 200 or body is None:
                    self.send_response(status if status != 200 else 404)
                    self.end_headers()
                    return
                if wrong:
                    body = body[::-1]
                self.send_response(200)
                self.send_header('Content-Length', str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def log_message(self, *a):
                pass

        self.httpd = http.server.ThreadingHTTPServer(('127.0.0.1', 0), Handler)
        self.httpd.daemon_threads = True
        threading.Thread(target=self.httpd.serve_forever, daemon=True).start()
        case.addCleanup(self.httpd.server_close)
        case.addCleanup(self.httpd.shutdown)
        self.base = 'http://127.0.0.1:%d/' % self.httpd.server_address[1]


class Rig:
    def __init__(self, case, n=3):
        self.dir = Path(tempfile.mkdtemp(prefix='burrow-inputs-test.'))
        case.addCleanup(shutil.rmtree, self.dir, True)
        self.files = {'pkg%d_1.0-1_amd64.deb' % i: ('deb %d ' % i).encode() * (50 + i) for i in range(n)}
        self.out = self.dir / 'inputs'

    def lock(self, snapshot_base):
        lines = ['# a test lock']
        for name, body in sorted(self.files.items()):
            uri = '%subuntu/%s/pool/main/p/pkg/%s' % (snapshot_base, SNAP, name)
            lines.append('oracle %s %s %d SHA512:%s' % (uri, name, len(body), hashlib.sha512(body).hexdigest()))
        p = self.dir / 'oracle-inputs.lock'
        p.write_text('\n'.join(lines) + '\n')
        return p

    def warm(self):
        (self.out / 'debs').mkdir(parents=True, exist_ok=True)
        for name, body in self.files.items():
            (self.out / 'debs' / name).write_bytes(body)

    def run(self, lock, librarian, archive, budget='60', file_seconds='3', pause='0', timeout=120, read='2'):
        env = dict(os.environ, ORACLE_INPUTS_PAUSE=pause, ORACLE_INPUTS_FILE_SECONDS=file_seconds,
                   ORACLE_INPUTS_READ_SECONDS=read)
        started = time.monotonic()
        p = subprocess.run([sys.executable, '-I', str(FETCH), 'fetch', '--lock', str(lock), '--set', 'oracle',
                            '--out', str(self.out), '--librarian', librarian, '--archive', archive,
                            '--budget', budget], capture_output=True, text=True, env=env, timeout=timeout)
        p.seconds = time.monotonic() - started
        p.all = p.stdout + p.stderr
        return p

    def complete(self):
        return all((self.out / 'debs' / n).is_file() and (self.out / 'debs' / n).read_bytes() == b
                   for n, b in self.files.items())


class Fetch(unittest.TestCase):
    def test_warm_run_asks_no_source(self):
        rig = Rig(self)
        lib, snap, pool = Source(self, rig.files), Source(self, rig.files), Source(self, rig.files)
        rig.warm()
        p = rig.run(rig.lock(snap.base), lib.base, pool.base + 'ubuntu/')
        self.assertEqual(p.returncode, 0, 'warm\n' + p.all)
        self.assertEqual(lib.hits + snap.hits + pool.hits, 0, 'warm-no-request')

    def test_no_snapshot_completes_from_the_librarian(self):
        rig = Rig(self)
        lib, snap, pool = Source(self, rig.files), Source(self, status=503), Source(self, status=503)
        p = rig.run(rig.lock(snap.base), lib.base, pool.base + 'ubuntu/')
        self.assertEqual(p.returncode, 0, 'no-snapshot\n' + p.all)
        self.assertTrue(rig.complete(), 'no-snapshot-complete')
        self.assertEqual(snap.hits, 0, 'no-snapshot-librarian-first')

    def test_pool_alone_completes(self):
        rig = Rig(self, n=2)
        lib, snap, pool = Source(self, status=503), Source(self, status=503), Source(self, rig.files)
        p = rig.run(rig.lock(snap.base), lib.base, pool.base + 'ubuntu/')
        self.assertEqual(p.returncode, 0, 'pool-only\n' + p.all)
        self.assertTrue(rig.complete(), 'pool-only-complete')

    def test_every_source_refused_is_named(self):
        rig = Rig(self, n=1)
        lib, snap, pool = Source(self, status=503), Source(self, status=503), Source(self, status=500)
        p = rig.run(rig.lock(snap.base), lib.base, pool.base + 'ubuntu/')
        self.assertEqual(p.returncode, 75, 'none\n' + p.all)
        self.assertRegex(p.all, r'FETCH-FAILURE oracle-inputs: pkg0_1\.0-1_amd64\.deb: cache, archive, librarian, snapshot',
                         'none-named')
        self.assertLess(p.seconds, 60, 'none-within-bounds')

    def test_the_pool_is_asked_first(self):
        rig = Rig(self)
        lib, snap, pool = Source(self, rig.files), Source(self, rig.files), Source(self, rig.files)
        p = rig.run(rig.lock(snap.base), lib.base, pool.base + 'ubuntu/')
        self.assertEqual(p.returncode, 0, 'pool-first\n' + p.all)
        self.assertEqual((pool.hits, lib.hits, snap.hits), (3, 0, 0), 'pool-first-only-the-pool')

    def test_not_found_is_not_a_failure(self):
        rig = Rig(self, n=4)
        lib, snap, pool = Source(self, rig.files), Source(self, status=503), Source(self, {})
        p = rig.run(rig.lock(snap.base), lib.base, pool.base + 'ubuntu/')
        self.assertEqual(p.returncode, 0, 'not-found\n' + p.all)
        self.assertEqual(pool.hits, 4, 'not-found-pool-still-asked-first')
        self.assertNotIn('archive asked last', p.all, 'not-found-not-counted')

    def test_wrong_bytes_are_refused(self):
        rig = Rig(self, n=1)
        lib, snap, pool = Source(self, rig.files, wrong=True), Source(self, rig.files), Source(self, status=503)
        p = rig.run(rig.lock(snap.base), lib.base, pool.base + 'ubuntu/')
        self.assertEqual(p.returncode, 0, 'wrong-bytes\n' + p.all)
        self.assertIn('MISMATCH pkg0_1.0-1_amd64.deb from librarian', p.all, 'wrong-bytes-named')
        self.assertTrue(rig.complete(), 'wrong-bytes-then-right')

    def test_a_failing_source_is_skipped_after_two(self):
        rig = Rig(self, n=4)
        lib, snap, pool = Source(self, status=503), Source(self, rig.files), Source(self, status=503)
        p = rig.run(rig.lock(snap.base), lib.base, pool.base + 'ubuntu/')
        self.assertEqual(p.returncode, 0, 'skip\n' + p.all)
        self.assertEqual(lib.hits, 2, 'skip-librarian-after-two')
        self.assertIn('librarian asked last from now on, after 2 consecutive failures', p.all, 'skip-named')

    def test_a_source_asked_last_is_still_asked(self):
        rig = Rig(self, n=4)
        names = sorted(rig.files)
        early = {n: rig.files[n] for n in names[:2]}
        lib, snap, pool = Source(self, rig.files, fail_first=2), Source(self, early), Source(self, status=503)
        p = rig.run(rig.lock(snap.base), lib.base, pool.base + 'ubuntu/')
        self.assertEqual(p.returncode, 0, 'last-still-asked\n' + p.all)
        self.assertTrue(rig.complete(), 'last-still-asked-complete')
        self.assertEqual(lib.hits, 4, 'last-still-asked-librarian-gave-the-rest')

    def test_budget_bounds_the_set(self):
        rig = Rig(self, n=4)
        lib, snap, pool = Source(self, stall=True), Source(self, stall=True), Source(self, stall=True)
        p = rig.run(rig.lock(snap.base), lib.base, pool.base + 'ubuntu/', budget='4', file_seconds='3')
        self.assertEqual(p.returncode, 75, 'budget\n' + p.all)
        self.assertIn('outran its 4 s budget', p.all, 'budget-named')
        self.assertLess(p.seconds, 30, 'budget-within')

    def test_stalled_source_is_ended_per_file(self):
        rig = Rig(self, n=1)
        lib, snap, pool = Source(self, stall=True), Source(self, rig.files), Source(self, status=503)
        p = rig.run(rig.lock(snap.base), lib.base, pool.base + 'ubuntu/', file_seconds='2')
        self.assertEqual(p.returncode, 0, 'stall\n' + p.all)
        self.assertLess(p.seconds, 20, 'stall-bounded')

    def test_a_second_round_gives_what_the_first_did_not(self):
        # R1: the librarian fails the first round and answers the second; the snapshot is out, the pool has none.
        rig = Rig(self, n=1)
        lib, snap, pool = Source(self, rig.files, fail_first=1), Source(self, status=503), Source(self, {})
        p = rig.run(rig.lock(snap.base), lib.base, pool.base + 'ubuntu/', file_seconds='10', pause='0.1')
        self.assertEqual(p.returncode, 0, 'round-two\n' + p.all)
        self.assertTrue(rig.complete(), 'round-two-complete')
        self.assertEqual(lib.hits, 2, 'round-two-librarian-asked-again')
        self.assertIn('round 2', p.all, 'round-two-named')

    def test_a_source_without_the_file_is_not_asked_again(self):
        # R2: the pool's 404 stands for every later round of that file.
        rig = Rig(self, n=1)
        lib, snap, pool = Source(self, status=503), Source(self, status=503), Source(self, {})
        p = rig.run(rig.lock(snap.base), lib.base, pool.base + 'ubuntu/', file_seconds='3', pause='0.1')
        self.assertEqual(p.returncode, 75, 'not-found-once\n' + p.all)
        self.assertEqual(pool.hits, 1, 'not-found-asked-once')

    def test_rounds_end_within_the_file_bound(self):
        # R3: every source fails at once; the rounds stop at the file's bound (plus at most one read bound).
        rig = Rig(self, n=1)
        lib, snap, pool = Source(self, status=503), Source(self, status=503), Source(self, status=500)
        p = rig.run(rig.lock(snap.base), lib.base, pool.base + 'ubuntu/', file_seconds='3', pause='0.1')
        self.assertEqual(p.returncode, 75, 'file-bound\n' + p.all)
        self.assertRegex(p.all, r'FETCH-FAILURE oracle-inputs: pkg0_1\.0-1_amd64\.deb: cache, archive, librarian, snapshot',
                         'file-bound-named')
        self.assertLess(p.seconds, 3 + 4 + 3, 'file-bound-holds')

    def test_a_later_round_try_ends_at_the_file_bound(self):
        # R6: the librarian fails the first round and never answers the second; its read wait (20 s) is far longer
        # than the file has left, and the try is cut to what is left.
        rig = Rig(self, n=1)
        lib, snap, pool = Source(self, fail_first=1, stall_after=1), Source(self, status=503), Source(self, {})
        p = rig.run(rig.lock(snap.base), lib.base, pool.base + 'ubuntu/', file_seconds='4', pause='0.01', read='10')
        self.assertEqual(p.returncode, 75, 'later-try\n' + p.all)
        self.assertIn('round 2', p.all, 'later-try-asked-again')
        self.assertEqual(lib.hits, 2, 'later-try-librarian-twice')
        self.assertLess(p.seconds, 4 + 2, 'later-try-ends-at-the-file-bound')

    def test_rounds_end_within_the_set_budget(self):
        # R4: the set's budget is shorter than the file's bound; no round starts past it.
        rig = Rig(self, n=1)
        lib, snap, pool = Source(self, status=503), Source(self, status=503), Source(self, status=500)
        p = rig.run(rig.lock(snap.base), lib.base, pool.base + 'ubuntu/', budget='2', file_seconds='30', pause='0.1')
        self.assertEqual(p.returncode, 75, 'set-budget\n' + p.all)
        self.assertLess(p.seconds, 2 + 4 + 3, 'set-budget-holds')

    def test_a_file_no_source_holds_ends_after_one_round(self):
        # R5: every remote source says it does not hold the file: nothing to ask again.
        rig = Rig(self, n=1)
        lib, snap, pool = Source(self, {}), Source(self, {}), Source(self, {})
        p = rig.run(rig.lock(snap.base), lib.base, pool.base + 'ubuntu/', file_seconds='30', pause='0.1')
        self.assertEqual(p.returncode, 75, 'all-not-found\n' + p.all)
        self.assertEqual((pool.hits, lib.hits, snap.hits), (1, 1, 1), 'all-not-found-one-round')
        self.assertLess(p.seconds, 10, 'all-not-found-fast')


BUILD_DAY = '20261110T000000Z'
FLOATED = {'ca-certificates'}


def lock_rows():
    return [l.split() for l in (ROOT / 'ci' / 'oracle-inputs.lock').read_text().splitlines()
            if l.strip() and not l.startswith('#')]


def declared():
    out = {}
    for line in (ROOT / 'ci' / 'packages.txt').read_text().splitlines():
        if line.strip() and not line.startswith('#'):
            name, _, version = line.partition('=')
            out[name.split(':')[0]] = version
    return out


class Repository(unittest.TestCase):
    def test_lock_shape(self):
        rows = lock_rows()
        self.assertTrue(rows, 'lock-not-empty')
        snapshot = re.search(r'^apt_snapshot = "([^"]+)"$', (ROOT / 'burrow-oracle.toml').read_text(), re.M)[1]
        names = []
        for r in rows:
            self.assertEqual(len(r), 5, 'lock-five-fields %s' % r)
            s, uri, name, size, digest = r
            self.assertEqual(s, 'oracle', 'lock-set')
            m = re.match(r'^https://snapshot\.ubuntu\.com/ubuntu/(\d{8}T\d{6}Z)/pool/[a-z]+/[^/]+/[^/]+/([^/]+\.deb)$', uri)
            self.assertTrue(m, 'lock-uri %s' % uri)
            package = name.split('_')[0]
            self.assertEqual(package, m[2].split('_')[0], 'lock-file-is-the-uri %s' % name)
            want = BUILD_DAY if package in FLOATED else snapshot
            self.assertEqual(m[1], want, 'lock-the-recipe-snapshot %s' % name)
            self.assertRegex(size, r'^\d+$', 'lock-size')
            self.assertRegex(digest, r'^SHA512:[0-9a-f]{128}$', 'lock-digest')
            names.append(package)
        self.assertEqual(len(names), len(set(names)), 'lock-one-line-a-package')
        self.assertTrue(FLOATED <= set(names), 'lock-holds-the-floated-version')

    def test_lock_is_the_declared_set(self):
        held = declared()
        self.assertTrue(held, 'declared-not-empty')
        for r in lock_rows():
            name, version = r[2].split('_')[:2]
            version = version.replace('%3a', ':')
            self.assertIn(name, held, 'declared-holds %s' % name)
            self.assertEqual(held[name].split(':', 1)[-1], version.split(':', 1)[-1], 'declared-version %s' % r[2])
        for want in ('build-essential', 'clang', 'lld', 'ca-certificates', 'curl', 'git', 'gnupg', 'python3',
                     'procps', 'zlib1g-dev', 'libssl-dev', 'xz-utils'):
            self.assertIn(want, held, 'declared-holds-the-recipe-package %s' % want)

    def test_recipe_is_offline(self):
        text = '\n'.join(l for l in (ROOT / 'ci' / 'oracle.Containerfile').read_text().splitlines()
                         if not l.lstrip().startswith('#'))
        for word in ('apt-get update', 'update --error-on', 'curl ', 'wget ', 'http://', 'https://', 'ADD ',
                     '--download-only', 'snapshot.ubuntu.com'):
            self.assertNotIn(word, text, 'offline-recipe-fetches-nothing (%s)' % word)
        self.assertIn('COPY inputs/debs/ /pins/debs/', text, 'offline-copies-the-locked-files')
        self.assertIn('/pins/debs/*.deb', text, 'offline-installs-the-locked-files')
        self.assertIn('ci/inputs/', (ROOT / '.gitignore').read_text().splitlines(), 'offline-inputs-not-committed')
        builder = (ROOT / 'tools' / 'oracle-image').read_text()
        self.assertIn('"--network=none"', builder, 'offline-build-has-no-network')
        self.assertIn('ci/oracle-inputs', builder, 'offline-builder-fetches-first')

    def test_workflow_wiring(self):
        text = (ROOT / '.github' / 'workflows' / 'ci.yml').read_text()
        linux = text.split('\n  linux:\n', 1)[1].split('\n  macos:\n', 1)[0]
        limit = int(re.search(r'^    timeout-minutes: (\d+)$', linux, re.M)[1])
        parts = re.split(r'\n(?=      - )', linux)
        def find(pred):
            return [i for i, s in enumerate(parts) if pred(s)]
        image_cache = find(lambda s: 'id: oracle-image-cache' in s)
        restore = find(lambda s: 'actions/cache/restore@' in s and 'path: ci/inputs\n' in s + '\n')
        image = find(lambda s: 'run: tools/oracle-image ensure --save-cache' in s)
        save = find(lambda s: 'actions/cache/save@' in s and 'path: ci/inputs\n' in s + '\n')
        self.assertTrue(image_cache and restore and image and save, 'wiring-inputs-steps')
        self.assertTrue(image_cache[0] < restore[0] < image[0] < save[0], 'wiring-inputs-order')
        key = "burrow-oracle-inputs-${{ hashFiles('ci/oracle-inputs.lock') }}"
        self.assertIn('key: ' + key, parts[restore[0]], 'wiring-inputs-keyed-by-the-lock')
        self.assertIn('key: ' + key, parts[save[0]], 'wiring-inputs-saved-under-the-lock')
        self.assertIn("steps.oracle-image-cache.outputs.cache-hit != 'true'", parts[restore[0]], 'wiring-inputs-only-for-a-build')
        self.assertIn("hashFiles('ci/inputs/sources.txt') != ''", parts[save[0]], 'wiring-save-only-a-complete-set')
        self.assertIn('!cancelled()', parts[save[0]], 'wiring-save-even-when-the-build-fails')
        step = re.search(r'^        timeout-minutes: (\d+)$', parts[image[0]], re.M)
        self.assertTrue(step and int(step[1]) * 60 >= 1800 + 300, 'wiring-image-step-covers-the-fetch')
        self.assertGreaterEqual(limit, int(step[1]) + 30, 'wiring-job-covers-the-image-step-and-the-suites')
        plan_test = text.split('\n  plan-test:\n', 1)[1].split('\n  linux:\n', 1)[0]
        self.assertIn('run: python3 -I ci/oracle-inputs-test.py', plan_test, 'wiring-rows-run-in-plan-test')


if __name__ == '__main__':
    unittest.main(verbosity=2)
