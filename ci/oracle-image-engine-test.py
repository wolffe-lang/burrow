#!/usr/bin/env python3
"""Real-engine warm witness after image preparation and oracle staging.

Uses the configured local Podman/Docker engine. Removes only the verified
recipe tag, denies pull/build through a command guard, loads the saved archive,
and probes with --network none. This does not claim the host is disconnected.
Call with SHELL=/bin/sh, a scratch HOME/TMPDIR and an isolated image name when
using a shared engine. No server, key generation or SSH source inspection.
"""
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys

ROOT = Path(__file__).resolve().parent.parent
GUARD = '''import json,os,subprocess,sys
from pathlib import Path
args=sys.argv[1:]
with Path(os.environ["BURROW_ENGINE_CALLS"]).open("a") as out:
    out.write(json.dumps(args)+"\\n")
allowed=args and (args[0] in ("info","load") or args[:2]==["image","inspect"])
if args and args[0]=="run":
    allowed="--pull=never" in args and "--network" in args and args[args.index("--network")+1]=="none"
if not allowed:
    sys.exit("offline engine guard refused command: "+(args[0] if args else "empty"))
sys.exit(subprocess.call([os.environ["BURROW_REAL_ENGINE"],*args]))
'''


def main():
    evidence = ROOT / "target/evidence/oracle-image-engine"
    evidence.mkdir(parents=True, exist_ok=True)
    for name in ("HOME", "TMPDIR"):
        Path(os.environ[name]).mkdir(parents=True, exist_ok=True)
    if os.environ.get("SHELL") != "/bin/sh":
        raise RuntimeError("call the witness with SHELL=/bin/sh and a scratch HOME/TMPDIR")
    engine = shutil.which(os.environ.get("BURROW_ENGINE", "podman"))
    if not engine:
        raise RuntimeError("configured engine missing")
    helper = [sys.executable, "-I", str(ROOT / "tools/oracle-image")]
    p = subprocess.run([*helper, "identity"], cwd=ROOT, check=True, capture_output=True, text=True)
    x = json.loads(p.stdout)
    metadata = ROOT / x["cache_path"] / "metadata.json"
    if not metadata.is_file():
        raise RuntimeError("prepare --save-cache before the engine witness")
    m = json.loads(metadata.read_text())
    # Ensure verifies the current image label/platform, and save verifies the
    # cached envelope/id against that image before any tag removal.
    subprocess.run([*helper, "save"], cwd=ROOT, check=True)
    print(f"PASS oracle-engine-archive bytes={m['archive_bytes']} sha256={m['archive_sha256']}", flush=True)
    guard = evidence / "offline-engine"
    guard.write_text("#!" + sys.executable + "\n" + GUARD)
    guard.chmod(0o700)
    calls = evidence / "calls.jsonl"
    calls.write_text("")
    env = dict(os.environ, BURROW_REAL_ENGINE=engine, BURROW_ENGINE=str(guard), BURROW_ENGINE_CALLS=str(calls))
    # No force, no running-container cleanup, no pruning or image-name search.
    subprocess.run([engine, "image", "rm", x["image"]], cwd=ROOT, check=True)
    subprocess.run([*helper, "restore"], cwd=ROOT, env=env, check=True)
    sentinel = evidence / "row-owned-sentinel"
    sentinel.write_text("row data is not part of an image\n")
    args = ["run", "--rm", "--pull=never", "--network", "none", "--memory", "6g", "--memory-swap", "6g", x["image"],
            "/bin/sh", "-c", "test -f /oracle-packages.txt && test ! -e /work/burrow/target/evidence/oracle-image-engine/row-owned-sentinel && test ! -d /work/burrow/.oracle"]
    subprocess.run([str(guard), *args], cwd=ROOT, env=env, check=True)
    print("PASS oracle-engine-image-excludes-row-volumes", flush=True)
    # A staged oracle must still pass the unchanged binary digests/version.
    # A missing stage fails offline rather than being silently fetched/skipped.
    env["BURROW_CONTAINER_ARGS"] = "--network none --memory 6g --memory-swap 6g"
    subprocess.run([str(ROOT / "tools/in-container"), "tools/fetch-oracle"], cwd=ROOT, env=env, check=True)
    print("PASS oracle-engine-oracle-digests-offline", flush=True)
    rows = [json.loads(line) for line in calls.read_text().splitlines()]
    if not any(a[0] == "load" for a in rows) or any(a[0] in ("pull", "build") for a in rows):
        raise RuntimeError("warm restore was not load-only")
    print("PASS oracle-engine-warm-local pull/build=denied probe-network=none", flush=True)


if __name__ == "__main__":
    try:
        main()
    except (OSError, ValueError, KeyError, RuntimeError, subprocess.CalledProcessError) as error:
        print("FAIL oracle-engine " + str(error), file=sys.stderr)
        sys.exit(1)
