#!/usr/bin/env python3
"""Hermetic oracle-image identity/cache rows; the engine is a recording fake."""
import io
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parent.parent
FAKE = r'''#!/usr/bin/env python3
import hashlib, io, json, os, pathlib, sys, tarfile
p=pathlib.Path(os.environ["FAKE_ENGINE_STATE"])
s=json.loads(p.read_text()); a=sys.argv[1:]
s["calls"].append(a)
def finish(rc=0, value=None):
 p.write_text(json.dumps(s))
 if value is not None: print(json.dumps(value))
 sys.exit(rc)
if a[0]=="info":
 osname,arch=s["platform"].split("/")
 if s.get("docker"): finish(value={"OSType":osname,"Architecture":{"amd64":"x86_64","arm64":"aarch64"}.get(arch,arch)})
 finish(value={"host":{"os":osname,"arch":arch}})
if a[:2]==["image","inspect"]:
 image=s["images"].get(a[-1])
 if not image: print("Error: no such image",file=sys.stderr)
 finish(0 if image else 1,[image] if image else None)
if a[0] in ("build","pull") and s.get("offline"):
 finish(91)
if a[0]=="pull": finish()
if a[0]=="build":
 ref=a[a.index("-t")+1]; labels={}
 for i,v in enumerate(a):
  if v=="--label":
   k,x=a[i+1].split("=",1); labels[k]=x
 osname,arch=s["platform"].split("/")
 s["images"][ref]={"Id":hashlib.sha256(json.dumps(a).encode()).hexdigest(),"Os":osname,"Architecture":arch,"Config":{"Labels":labels}}
 finish()
if a[0]=="run":
 if a[-1]=="/oracle-packages.txt" and any(x in s["images"] for x in a): print(s.get("packages","x 1")); finish()
 finish(0 if any(x in s["images"] for x in a) else 92)
if a[0]=="save":
 ref=a[-1]; out=pathlib.Path(a[a.index("-o")+1]); image=s["images"][ref]
 with tarfile.open(out,"w") as t:
  for name,data in (("manifest.json",json.dumps([{"Config":"config.json","RepoTags":[ref],"Layers":[]}]).encode()),
                    ("config.json",json.dumps(image).encode()),("fake-image.json",json.dumps({"ref":ref,"image":image}).encode())):
   m=tarfile.TarInfo(name); m.size=len(data); t.addfile(m,io.BytesIO(data))
 finish()
if a[0]=="rmi":
 s["images"].pop(a[-1],None); finish()
if a[0]=="load":
 with tarfile.open(a[a.index("-i")+1]) as t: data=json.load(t.extractfile("fake-image.json"))
 s["images"][data["ref"]]=data["image"]; finish()
finish(93)
'''


class Fixture:
    def __init__(self):
        parent=ROOT/"target"/"oracle-image-fixtures"
        parent.mkdir(parents=True,exist_ok=True)
        self.temp=tempfile.TemporaryDirectory(dir=parent)
        self.root=Path(self.temp.name)
        for name in ("tools","ci","home","tmp"):
            (self.root/name).mkdir()
        for name in ("tools/in-container","tools/oracle-image","ci/oracle-image-contract.json",
                     "ci/oracle.Containerfile","burrow-oracle.toml","ci/oracle-inputs"):
            p=ROOT/name
            if p.exists(): shutil.copyfile(p,self.root/name)
        # One locked stand-in input, already fetched (a warm inputs cache); its sources are nowhere, so a
        # missing file is a fetch failure at once and nothing leaves the machine. The image holds `x 1`.
        deb=b"a stand-in package\n"
        (self.root/"ci/oracle-inputs.lock").write_text("oracle http://127.0.0.1:9/ubuntu/20261101T000000Z/pool/main/x/x/x_1_amd64.deb x_1_amd64.deb %d SHA512:%s\n"%(len(deb),__import__("hashlib").sha512(deb).hexdigest()))
        (self.root/"ci/packages.txt").write_text("x=1\n")
        (self.root/"ci/inputs/debs").mkdir(parents=True)
        (self.root/"ci/inputs/debs/x_1_amd64.deb").write_bytes(deb)
        # Only the executable invoked after -- is run; no fetch/network here.
        (self.root/"ci/fetch-retry").write_text('import subprocess,sys\nsys.exit(subprocess.call(sys.argv[sys.argv.index("--")+1:]))\n')
        self.engine=self.root/"engine"
        self.engine.write_text(FAKE); self.engine.chmod(0o755)
        self.state=self.root/"engine.json"
        self.state.write_text(json.dumps(dict(platform="linux/amd64",images={},calls=[])))
        self.env={"PATH":os.environ.get("PATH","/usr/bin:/bin"),"HOME":str(self.root/"home"),
                  "TMPDIR":str(self.root/"tmp"),"SHELL":"/bin/sh","LC_ALL":"C",
                  "BURROW_ENGINE":str(self.engine),"FAKE_ENGINE_STATE":str(self.state),
                  "ORACLE_INPUTS_ARCHIVE":"http://127.0.0.1:9/","ORACLE_INPUTS_LIBRARIAN":"http://127.0.0.1:9/",
                  "ORACLE_INPUTS_PAUSE":"0","ORACLE_INPUTS_BUDGET":"20","ORACLE_INPUTS_FILE_SECONDS":"2"}
    def __enter__(self): return self
    def __exit__(self,*args): self.temp.cleanup()
    def data(self): return json.loads(self.state.read_text())
    def set(self,**fields):
        s=self.data(); s.update(fields); self.state.write_text(json.dumps(s))
    def run(self,*args,ok=True):
        p=subprocess.run(args,cwd=self.root,env=self.env,capture_output=True,text=True,timeout=30)
        assert (p.returncode==0)==ok, f"exit={p.returncode} expected_ok={ok} stdout={p.stdout!r} stderr={p.stderr!r}"
        return p
    def container(self): return self.run("/bin/sh","tools/in-container","true")
    def helper(self,*args,**kwargs): return self.run(sys.executable,"-I","tools/oracle-image",*args,**kwargs)
    def identity(self): return json.loads(self.helper("identity").stdout)
    def builds(self): return [x for x in self.data()["calls"] if x[0]=="build"]


def identity():
    with Fixture() as f:
        x=f.identity()
        assert x["platform"]=="linux/amd64" and len(x["identity"])==64
        assert x["image"].endswith(":"+x["identity"])
        assert x["cache_key"].endswith(x["identity"])
        assert x["recipe_sha256"] and x["apt_snapshot"]=="20261101T000000Z"
        assert x["inputs_lock_sha256"] and x["fetcher_sha256"], "identity does not cover the inputs lock and the fetcher"
        f.set(docker=True)
        assert f.identity()==x, "Docker and Podman disagree on the normalized platform"
        output=f.root/"github-output"
        f.helper("identity","--github-output",str(output))
        written=dict(line.split("=",1) for line in output.read_text().splitlines())
        assert all(written[k]==x[k] for k in ("cache_key","cache_path","image","identity"))
        f.env["BURROW_IMAGE"]="localhost/alternate-oracle"
        y=f.identity()
        assert y["identity"]==x["identity"], "image spelling changed recipe content identity"
        assert y["cache_path"]!=x["cache_path"] and y["cache_key"]!=x["cache_key"], "custom image name shares a conflicting archive envelope"


def cold():
    with Fixture() as f:
        f.helper("ensure","--save-cache")
        assert len(f.builds())==1
        x=f.identity(); directory=f.root/x["cache_path"]
        assert (directory/"image.tar").is_file() and (directory/"metadata.json").is_file()
        f.container()
        assert len(f.builds())==1


def warm():
    with Fixture() as f:
        f.helper("ensure","--save-cache")
        f.set(images={},calls=[],offline=True)
        p=f.helper("restore")
        assert "loaded" in p.stderr.lower()
        f.container()
        calls=f.data()["calls"]
        assert len([a for a in calls if a[0]=="load"])==1
        assert not any(a[0] in ("pull","build") for a in calls)
        assert all("--pull=never" in a for a in calls if a[0]=="run"), "warm run may implicitly pull a missing image"


def changed_recipe():
    with Fixture() as f:
        f.container()
        p=f.root/"ci/oracle.Containerfile"; p.write_text(p.read_text()+"\n# recipe mutation\n")
        f.container()
        builds=f.builds()
        assert len(builds)==2 and builds[0][builds[0].index("-t")+1]!=builds[1][builds[1].index("-t")+1]


def changed_snapshot():
    with Fixture() as f:
        f.container()
        p=f.root/"burrow-oracle.toml"; p.write_text(p.read_text().replace('20261101T000000Z','20261102T000000Z'))
        f.container()
        builds=f.builds()
        assert len(builds)==2, f"snapshot-only change reused stale image: builds={len(builds)} calls={f.data()['calls']}"
        assert builds[0][builds[0].index("-t")+1]!=builds[1][builds[1].index("-t")+1]


def changed_input(name):
    with Fixture() as f:
        f.container()
        p=f.root/name; p.write_text(p.read_text()+"\n# input mutation\n")
        f.container()
        builds=f.builds()
        assert len(builds)==2, f"{name}-only change reused stale image: builds={len(builds)}"
        assert builds[0][builds[0].index("-t")+1]!=builds[1][builds[1].index("-t")+1]


def changed_lock(): changed_input("ci/oracle-inputs.lock")


def changed_fetcher(): changed_input("ci/oracle-inputs")


def inputs_first():
    with Fixture() as f:
        p=f.helper("ensure")
        builds=f.builds()
        assert len(builds)==1 and "--network=none" in builds[0], f"the build is not offline: {builds}"
        assert (f.root/"ci/inputs/sources.txt").is_file(), "the inputs were not fetched before the build"
        assert p.stdout.splitlines()==[f.identity()["image"]], f"ensure's stdout is not the image alone: {p.stdout!r}"
    with Fixture() as f:
        (f.root/"ci/inputs/debs/x_1_amd64.deb").unlink()
        p=f.helper("ensure",ok=False)
        assert p.returncode==75, f"a fetch failure is not exit 75: {p.returncode}"
        assert "FETCH-FAILURE" in p.stderr, "the fetch failure is not named"
        assert not f.builds(), "a build ran after a fetch failure"


def declared_set():
    with Fixture() as f:
        f.set(packages="x 2")
        p=f.helper("ensure","--save-cache",ok=False)
        assert "ci/packages.txt" in p.stderr, f"the declared set was not checked: {p.stderr!r}"
        x=f.identity()
        assert not (f.root/x["cache_path"]/"image.tar").exists(), "an image off the declared set was saved"
        assert x["image"] not in f.data()["images"], "an image off the declared set was kept"


def changed_platform():
    with Fixture() as f:
        f.container(); f.set(platform="linux/arm64"); f.container()
        assert len(f.builds())==2, "platform-only change reused stale image"


def corrupt():
    for mutation in ("archive","same-size-archive","identity","image-id","platform","label"):
        with Fixture() as f:
            f.helper("ensure","--save-cache")
            x=f.identity(); directory=f.root/x["cache_path"]
            p=directory/"metadata.json"; meta=json.loads(p.read_text())
            if mutation=="archive":
                with (directory/"image.tar").open("ab") as out: out.write(b"bad")
            elif mutation=="same-size-archive":
                archive=directory/"image.tar"
                with archive.open("r+b") as out:
                    out.seek(-1,2); out.write(bytes([1]))
            elif mutation=="identity": meta["identity"]="0"*64
            elif mutation=="image-id": meta["image_id"]="sha256:"+"0"*64
            elif mutation=="platform": meta["platform"]="linux/arm64"
            else:
                # Make the loaded image's identity label wrong while keeping
                # the cache envelope consistent: post-load inspection matters.
                import hashlib,tarfile
                with tarfile.open(directory/"image.tar") as t: item=json.load(t.extractfile("fake-image.json"))
                item["image"]["Config"]["Labels"]={}
                with tarfile.open(directory/"image.tar","w") as t:
                    data=json.dumps(item).encode(); h=tarfile.TarInfo("fake-image.json"); h.size=len(data); t.addfile(h,io.BytesIO(data))
                    data=json.dumps([{"RepoTags":[x["image"]],"Config":"config.json","Layers":[]}]).encode(); h=tarfile.TarInfo("manifest.json"); h.size=len(data); t.addfile(h,io.BytesIO(data))
                meta["archive_sha256"]=hashlib.sha256((directory/"image.tar").read_bytes()).hexdigest()
            p.write_text(json.dumps(meta))
            f.set(images={},calls=[],offline=True)
            f.helper("restore",ok=False)
            assert not any(a[0] in ("pull","build") for a in f.data()["calls"])
            if mutation in ("image-id","label"):
                assert any(a[0]=="load" for a in f.data()["calls"]), "post-load identity check was not reached"


def oracle_digests():
    text=(ROOT/".github/workflows/ci.yml").read_text()
    assert "tools/fetch-toolchain && tools/fetch-oracle" in text
    assert text.index("tools/oracle-image ensure --save-cache") < text.index("tools/fetch-toolchain && tools/fetch-oracle")
    assert "cache-hit" not in text.split("name: Stage digest-pinned toolchain and the OpenSSH oracle",1)[1].split("- name:",1)[0]


def wiring():
    text=(ROOT/".github/workflows/ci.yml").read_text()
    for token in ("oracle-image-identity", "actions/cache/restore@v4", "actions/cache/save@v4", "tools/oracle-image ensure --save-cache", "ci/oracle-image-test.py"):
        assert token in text, f"missing cache wiring: {token}"
    assert 'docker pull -q "$base"' not in text, "warm cache still pulls unconditionally"


def main():
    rows=[("oracle-image-identity",identity),("oracle-cache-cold",cold),("oracle-cache-warm-offline",warm),
          ("oracle-cache-recipe-change",changed_recipe),("oracle-cache-snapshot-change",changed_snapshot),
          ("oracle-cache-lock-change",changed_lock),("oracle-cache-fetcher-change",changed_fetcher),
          ("oracle-cache-platform-change",changed_platform),("oracle-build-inputs-first",inputs_first),
          ("oracle-build-declared-set",declared_set),("oracle-cache-corrupt-or-wrong-image",corrupt),
          ("oracle-cache-oracle-digests",oracle_digests),("oracle-cache-wiring",wiring)]
    contract=json.loads((ROOT/"ci/oracle-image-contract.json").read_text())
    assert [name for name,_ in rows]==contract["required_rows"]
    failed=0
    for name,fn in rows:
        try: fn(); print("PASS "+name,flush=True)
        except Exception as e: failed+=1; print(f"FAIL {name} {type(e).__name__}: {e}",flush=True)
    return min(failed,100)


if __name__=="__main__": sys.exit(main())
