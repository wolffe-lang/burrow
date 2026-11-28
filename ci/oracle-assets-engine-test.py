#!/usr/bin/env python3
"""Real-engine asset round-trip, including host-unreadable installed files.

Uses only the configured Podman/Docker engine and staged public assets.
Protection changes affect two explicit fixture paths in this checkout, never
host configuration. No keys are generated and no SSH source is inspected.
"""
import json
import os
from pathlib import Path
import runpy
import shutil
import stat
import subprocess
import sys

ROOT = Path(__file__).resolve().parent.parent


def module():
    return runpy.run_path(str(ROOT / 'tools/oracle-assets'))


def internal(command):
    if os.environ.get('BURROW_IN_CONTAINER') != '1':
        raise RuntimeError('fixture operation requires the image')
    m = module(); prefix = m['pins']()[2]
    scratch = ROOT / '.oracle/build/asset-cache-protected-fixture'
    receipt = ROOT / 'target/evidence/oracle-assets-fixture.json'
    key = ROOT / prefix / 'libexec/ssh-keysign'
    if command == '--protect':
        if scratch.exists() or key.is_symlink():
            raise RuntimeError('fixture path already exists or is symbolic')
        original = key.stat()
        receipt.parent.mkdir(parents=True, exist_ok=True)
        receipt.write_text(json.dumps(dict(uid=original.st_uid, gid=original.st_gid, mode=stat.S_IMODE(original.st_mode))))
        scratch.mkdir(parents=True, mode=0o700)
        (scratch / 'sentinel').write_text('synthetic non-key scratch\n')
        os.chown(scratch / 'sentinel', 1234, 1234)
        os.chown(scratch, 1234, 1234)
        os.chown(key, 1234, 1234)
        os.chmod(key, stat.S_IMODE(original.st_mode))
    elif command == '--remove-assets':
        for name in m['asset_roots']():
            p = ROOT / name
            if p.is_symlink(): raise RuntimeError('refuse symbolic asset root')
            if p.is_dir(): shutil.rmtree(p)
            else: p.unlink()
    elif command == '--cleanup':
        saved = json.loads(receipt.read_text())
        if scratch.exists():
            os.chown(scratch, 0, 0)
            shutil.rmtree(scratch)
        if key.exists():
            os.chown(key, saved['uid'], saved['gid']); os.chmod(key, saved['mode'])
    else:
        raise RuntimeError('unknown fixture operation')


def image_fixture(command):
    subprocess.run(['/bin/sh', str(ROOT / 'tools/in-container'), 'python3', '-I',
                    'ci/oracle-assets-engine-test.py', command], cwd=ROOT, check=True)


def main():
    if len(sys.argv) > 1:
        internal(sys.argv[1]); return
    if os.geteuid() == 0 or os.environ.get('SHELL') != '/bin/sh':
        raise RuntimeError('run the host witness unprivileged with SHELL=/bin/sh and scratch HOME/TMPDIR')
    for name in ('HOME', 'TMPDIR'): Path(os.environ[name]).mkdir(parents=True, exist_ok=True)
    helper = [sys.executable, '-I', str(ROOT / 'tools/oracle-assets')]
    m = module(); prefix = m['pins']()[2]
    evidence = m['host_evidence']()
    inherited = (evidence / 'oracle-assets-produced.json').exists()
    print('PASS asset-engine-host-receipt-parent inherited-cold-receipt=' + str(inherited).lower(), flush=True)
    # Both a cold package and a fresh warm restore must support this witness.
    x = json.loads(subprocess.check_output([*helper, 'identity'], cwd=ROOT, text=True))
    archive = ROOT / x['cache_path'] / 'assets.tar'
    baseline = m['digest'](archive)
    try:
        image_fixture('--protect')
        raw = ROOT / 'target/evidence/oracle-assets-legacy.tar'
        p = subprocess.run(['tar', '-cf', str(raw), '.oracle/build/asset-cache-protected-fixture',
                            prefix + '/libexec/ssh-keysign'], cwd=ROOT, capture_output=True, text=True)
        raw.unlink(missing_ok=True)
        if p.returncode == 0 or 'Permission denied' not in p.stderr:
            raise RuntimeError('host-unreadable control did not fail by permissions')
        print('PASS asset-engine-legacy-unreadable exit=' + str(p.returncode), flush=True)
        subprocess.run([*helper, 'pack'], cwd=ROOT, check=True)
        if m['digest'](archive) != baseline:
            raise RuntimeError('ownership/build-scratch changed the canonical archive')
        print('PASS asset-engine-host-readable-canonical-archive', flush=True)
        # This is the production checked command, with a simulated failed
        # server lookup. A warning/empty hit must never turn it green.
        failed = subprocess.run([*helper, 'check-save', 'false'], cwd=ROOT, capture_output=True, text=True)
        if failed.returncode != 1 or 'saved exact cache key was not restored' not in failed.stderr:
            raise RuntimeError('failed save did not fail the checked command')
        print('PASS asset-engine-failed-save-fatal observed=1', flush=True)
        subprocess.run([*helper, 'check-save', 'true'], cwd=ROOT, check=True)
        image_fixture('--remove-assets')
        subprocess.run([*helper, 'restore'], cwd=ROOT, check=True)
        subprocess.run([*helper, 'verify-cache'], cwd=ROOT, check=True)
        print('PASS asset-engine-restored-complete-inventory-and-pins', flush=True)
    finally:
        if (ROOT / 'target/evidence/oracle-assets-fixture.json').is_file():
            image_fixture('--cleanup')


if __name__ == '__main__':
    try:
        main()
    except (OSError, ValueError, KeyError, RuntimeError, subprocess.CalledProcessError) as error:
        print('FAIL asset-engine ' + str(error), file=sys.stderr)
        sys.exit(1)
