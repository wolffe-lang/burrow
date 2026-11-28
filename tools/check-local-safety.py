#!/usr/bin/env python3
"""Local terminal safety regressions; no SSH or user shell is started here."""
import ast
import importlib.util
import json
import os
from pathlib import Path
import runpy
import subprocess
import struct
import sys
from types import SimpleNamespace
from unittest.mock import patch

ROOT = Path(__file__).resolve().parent.parent


class SafeCapture(Exception):
    pass


def load_tool():
    return runpy.run_path(str(ROOT / "tools" / "check-server-local"), run_name="local_safety_import")


def helper():
    path = ROOT / "tools" / "localproc.py"
    assert path.exists(), "owned-child dispatcher is missing"
    spec = importlib.util.spec_from_file_location("localproc_safety", path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def no_groups():
    for name in ("check-server-local", "localproc.py"):
        path = ROOT / "tools" / name
        if not path.exists():
            continue
        tree = ast.parse(path.read_text())
        for node in ast.walk(tree):
            if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute):
                assert node.func.attr not in ("killpg", "killall"), f"forbidden group/name dispatcher in {name}:{node.lineno}"
    m = helper()
    invocations = []
    def dispatch(argv, **kwargs):
        assert argv in (["/bin/kill", "-TERM", "123"], ["/bin/kill", "-KILL", "123"]), "not one recorded positive PID per signal command"
        invocations.append(argv)
        return SimpleNamespace(returncode=0, stderr="")
    with patch.object(m.subprocess, "run", side_effect=dispatch):
        m.deliver(123, "TERM")
        m.deliver(123, "KILL")
        for bad in (0, -1, True):
            try:
                m.deliver(bad, "TERM")
            except m.OwnershipError:
                pass
            else:
                raise AssertionError("dispatcher accepted a nonpositive/noninteger PID")
    assert len(invocations) == 2
    calls = []
    class Process:
        pid = 123
        args = ["/fixture/client", "nonce"]
        returncode = None
        def poll(self): return self.returncode
    p = Process()
    child = m.OwnedChild(p, record=calls.append)
    with patch.object(m, "parent_pid", return_value=os.getpid()), patch.object(m, "command_line", return_value=tuple(p.args)), patch.object(m, "deliver", side_effect=lambda pid, sig: calls.append((pid, sig))):
        child.signal("TERM")
        child.signal("KILL")
    assert [x for x in calls if isinstance(x, tuple)] == [(123, "TERM"), (123, "KILL")]
    assert len([x for x in calls if isinstance(x, dict) and x.get("event") == "identity"]) == 2


def mismatch_payload_synthetic():
    # Constructed on Linux: this is not a captured macOS command line.
    m = helper()
    class Process:
        pid = 123
        args = ["/synthetic/launcher", "-I", "/synthetic/with space/probe.py", "", "stubborn"]
        returncode = None
        def poll(self): return self.returncode
    for actual in ("/synthetic/other-image -I /synthetic/with space/probe.py  stubborn\tend",
                   ("/synthetic/other-image", "-I", "/synthetic/with space/probe.py", "", "stubborn")):
        p = Process()
        with patch.object(m, "parent_pid", return_value=os.getpid()), patch.object(m, "command_line", return_value=actual), \
             patch.object(m, "deliver", side_effect=AssertionError("mismatch dispatched a signal")) as deliver:
            try:
                m.OwnedChild(p).signal("TERM")
            except m.OwnershipError as error:
                payload = json.loads(str(error))
            else:
                raise AssertionError("mismatch did not fail closed")
            assert not deliver.called
        assert payload["event"] == "identity-refused" and payload["pid"] == 123
        assert payload["reason"] in ("lossless argv unavailable", "executable differs without a child report")
        assert not {"recorded_argv", "observed_command_line", "expected_comparison"} & set(payload)


def hosted_framework_form():
    # Hosted run 46115409041, as supplied by the coordinator. Work-directory
    # spelling is normalized; this is not a captured raw sysctl buffer.
    m = helper()
    launched = "/opt/homebrew/opt/python@3.15/bin/python3.15"
    became = "/opt/homebrew/Cellar/python@3.15/3.15.2/Frameworks/Python.framework/Versions/3.15/Resources/Python.app/Contents/MacOS/Python"
    tail = ["-I", "/fixture/work/target/local-lifecycle-captured/cleanup-child.py",
            "/fixture/work/target/local-lifecycle-captured/release-stubborn", "stubborn"]
    class Process:
        pid = 123
        args = [launched] + tail
        returncode = None
        def poll(self): return self.returncode
    class Report:
        def get(self):
            return {"version": 1, "pid": 123, "ppid": os.getpid(), "argv": [became] + tail}
        def close(self): pass
    delivered = []
    child = m.OwnedChild(Process())
    child.exec_report = Report()
    with patch.object(m, "parent_pid", return_value=os.getpid()), \
         patch.object(m, "command_line", return_value=tuple([became] + tail)), \
         patch.object(m, "deliver", side_effect=lambda pid, sig: delivered.append((pid, sig))):
        child.signal("TERM")
    assert delivered == [(123, "TERM")]


def strict_identity_negatives():
    m = helper()
    launched = ["/fixture/launcher", "-I", "/fixture/a b.py", "", "stubborn"]
    became = "/fixture/Python.app/Python"
    class Process:
        pid = 123
        args = launched
        returncode = None
        def poll(self): return self.returncode
    good = {"version": 1, "pid": 123, "ppid": os.getpid(), "argv": [became] + launched[1:]}
    split = [became, "-I", "/fixture/a", "b.py", "", "stubborn"]
    assert " ".join(split[1:]) == " ".join(launched[1:]), "fixture must collide under flattening"
    cases = [(tuple(split), good, os.getpid()),
             (" ".join(launched), good, os.getpid()),
             (tuple(good["argv"]), None, os.getpid()),
             (tuple(good["argv"]), dict(good, pid=124), os.getpid()),
             (tuple(good["argv"]), dict(good, ppid=os.getpid()+1), os.getpid()),
             (tuple(good["argv"]), dict(good, argv=["Python"] + launched[1:]), os.getpid()),
             (tuple(good["argv"]), dict(good, argv=[became] + launched[1:-1]), os.getpid()),
             (tuple(launched), None, os.getpid()+1)]
    for actual, data, parent in cases:
        class Report:
            def get(self): return data
            def close(self): pass
        child = m.OwnedChild(Process())
        child.exec_report = Report() if data is not None else None
        with patch.object(m, "parent_pid", return_value=parent), patch.object(m, "command_line", return_value=actual), \
             patch.object(m, "deliver", side_effect=AssertionError("unverified identity dispatched")) as deliver:
            try:
                child.signal("TERM")
            except m.OwnershipError:
                pass
            else:
                raise AssertionError("ambiguous, unbound or mismatched identity accepted")
            assert not deliver.called


def darwin_adapter_synthetic():
    m = helper()
    args = ("/fixture/Python.app/Python", "-I", "/fixture/path with spaces/probe.py", "", "stubborn")
    raw = struct.pack("=i", len(args)) + b"/fixture/exec-image\0\0\0" + b"\0".join(x.encode() for x in args) + b"\0ENV_NOT_ARGV=synthetic\0"
    assert m.parse_darwin_argv(raw) == args
    for bad in (b"", struct.pack("=i", 0)+raw[4:], struct.pack("=i", 1000000)+raw[4:],
                struct.pack("=i", 1)+b"/exec\0\0unterminated"):
        try:
            m.parse_darwin_argv(bad)
        except m.OwnershipError:
            pass
        else:
            raise AssertionError("malformed process-argument data accepted")
    calls = []
    class Query:
        def __call__(self, mib, count, out, size, new, newlen):
            key = tuple(mib[i] for i in range(count))
            calls.append(key)
            size_ptr = m.ctypes.cast(size, m.ctypes.POINTER(m.ctypes.c_size_t))
            if key == (1, 8):
                assert size_ptr[0] == m.ctypes.sizeof(m.ctypes.c_int), "KERN_ARGMAX input size is not sizeof(int)"
                m.ctypes.cast(out, m.ctypes.POINTER(m.ctypes.c_int))[0] = 2048
                size_ptr[0] = m.ctypes.sizeof(m.ctypes.c_int)
                return 0
            assert key == (1, 49, 123), "adapter queried another PID"
            # Model the real failing call, not just a buffer that is large
            # enough for this small synthetic result. The kernel rejects a
            # request padded beyond KERN_ARGMAX with EINVAL.
            if size_ptr[0] != 2048:
                m.ctypes.set_errno(22)
                return -1
            m.ctypes.memmove(out, raw, len(raw))
            size_ptr[0] = len(raw)
            return 0
    with patch.object(m.ctypes, "CDLL", return_value=SimpleNamespace(sysctl=Query())):
        assert m.darwin_argv(123) == args
    assert calls == [(1, 8), (1, 49, 123)]


def exec_report_binding():
    m = helper()
    data = {"version": 1, "nonce": "bound", "pid": 123, "ppid": os.getpid(),
            "argv": ["/fixture/became", "-I", "/fixture/a b.py", "", "stubborn"]}
    cases = [(data, b"", True), (dict(data, nonce="other"), b"", False),
             (dict(data, pid=124), b"", False), (dict(data, ppid=os.getpid()+1), b"", False),
             (dict(data, version=True), b"", False), (dict(data, argv=[]), b"", False),
             (data, b"trailing-frame", False)]
    for item, suffix, accepted in cases:
        r, w = os.pipe()
        encoded = json.dumps(item).encode()
        os.write(w, struct.pack("!I", len(encoded)) + encoded + suffix)
        os.close(w)
        report = m.ExecReport(r, "bound", 123, os.getpid())
        try:
            result = report.get()
        except m.OwnershipError:
            assert not accepted
        else:
            assert accepted and result["argv"] == data["argv"]
        finally:
            report.close()
        try:
            os.fstat(r)
        except OSError:
            pass
        else:
            raise AssertionError("report pipe leaked")


def identities():
    m = helper()
    class Process:
        pid = 123
        args = ["/fixture/client", "nonce"]
        returncode = None
        def poll(self): return self.returncode
    for pid in (0, -1, 123):
        p = Process()
        p.pid = pid
        delivered = []
        try:
            child = m.OwnedChild(p)
            with patch.object(m, "parent_pid", return_value=os.getpid()), patch.object(m, "command_line", return_value=("/not-the-child",)), patch.object(m, "deliver", side_effect=lambda *x: delivered.append(x)):
                child.signal("TERM")
        except (m.OwnershipError, ValueError):
            pass
        else:
            raise AssertionError("invalid ownership was accepted")
        assert not delivered
    p = Process()
    p.returncode = 0
    with patch.object(m, "parent_pid", return_value=os.getpid()), patch.object(m, "command_line", side_effect=AssertionError("read exited child")), patch.object(m, "deliver", side_effect=AssertionError("signalled exited child")):
        m.OwnedChild(p).signal("TERM")


def reaps():
    m = helper()
    events = []
    class Process:
        pid = 123
        args = ["/fixture/client", "nonce"]
        returncode = None
        waits = 0
        def poll(self): return self.returncode
        def wait(self, timeout=None):
            self.waits += 1
            if self.waits == 1:
                raise subprocess.TimeoutExpired(self.args, timeout)
            self.returncode = -9
            return self.returncode
    p = Process()
    with patch.object(m, "parent_pid", return_value=os.getpid()), patch.object(m, "command_line", return_value=tuple(p.args)), patch.object(m, "deliver", side_effect=lambda pid, sig: events.append((pid, sig))):
        rc = m.OwnedChild(p, record=events.append).stop(grace=0.01)
    assert rc == -9 and p.waits == 2
    assert [x for x in events if isinstance(x, tuple)] == [(123, "TERM"), (123, "KILL")]
    assert any(isinstance(x, dict) and x.get("event") == "reaped" for x in events), "no wait/reap receipt"


def capture_signal(which, tty=b"/dev/ttyfixture"):
    d = load_tool()
    fn = d[which]
    g = fn.__globals__
    class FakeLocal:
        port = 12345
        user = "fixture"
        home = Path("/fixture/home")
        probe = Path("/fixture/local-signal-probe")
        lifecycle = []
        def ssh(self, args, **kwargs):
            raise AssertionError("script signal witness: " + repr(args))
        def lines(self): return ["fixture signal INT"]
    g["L"] = FakeLocal()
    def terminal(args, **kwargs):
        text = " ".join(args)
        assert "trap " not in text and "kill " not in text and "kill -" not in text, "script signal witness: " + text
        if "local-signal-probe" in text:
            raise SafeCapture()
        return 3, tty + b"\r\n40 132\r\nready\r\n50 100\r\n", [], []
    g["on_terminal"] = terminal
    g["restored"] = lambda *a: None
    g["signal_probe_command"] = lambda *a: "exec /fixture/local-signal-probe nonce"
    with patch("os.path.exists", return_value=True), patch("subprocess.run", return_value=SimpleNamespace(stderr="OpenSSH_fixture", stdout="", returncode=0)):
        try:
            fn()
        except SafeCapture:
            return
    raise AssertionError("no probe command was captured")


def keeper_protocol():
    m = helper()
    class Process:
        pid = 123
        args = ["/fixture/client"]
        returncode = None
        def poll(self): return self.returncode
        def wait(self, timeout=None):
            self.returncode = -15
            return self.returncode
    p = Process()
    events = []
    reads = []
    def read(fd, count):
        reads.append(fd)
        assert len(reads) == 1, "unknown control was ignored"
        return b"NOT-A-COMMAND\n"
    def write(fd, data):
        events.append(json.loads(data))
        return len(data)
    with patch.object(m.subprocess, "Popen", return_value=p), \
         patch.object(m.signal, "signal"), patch.object(m.select, "select", return_value=([7], [], [])), \
         patch.object(m.os, "read", side_effect=read), patch.object(m.os, "write", side_effect=write), \
         patch.object(m.os, "close"), patch.object(m, "parent_pid", return_value=os.getpid()), patch.object(m, "command_line", return_value=tuple(p.args)), \
         patch.object(m, "deliver"):
        rc = m.keeper(8, 7, p.args)
    assert rc == 1 and any(e.get("event") == "error" and "unknown keeper control" in e.get("reason", "") for e in events)
    assert all(e.get("pid") == 123 for e in events)


def scratch_environment():
    d = load_tool()
    local = d["Local"].__new__(d["Local"])
    local.home = Path("/fixture/work/home")
    local.user = "fixture"
    local.env.__func__.__globals__["WORK"] = Path("/fixture/work")
    env = local.env()
    assert env["SHELL"] == "/bin/sh" and env["HOME"] == str(local.home)
    assert env.get("TMPDIR") == "/fixture/work/tmp", "compiler children lose the private TMPDIR"


def stdin_closure():
    m = helper()
    class Pipe:
        closed = False
        def write(self, data):
            raise BrokenPipeError("fixture closed stdin")
        def close(self): self.closed = True
    pipe = Pipe()
    try:
        m.feed(pipe, b"fixture")
    except BrokenPipeError:
        pass
    else:
        raise AssertionError("stdin failure was swallowed")
    assert pipe.closed, "stdin writer leaked after write failure"


def wired():
    d = load_tool()
    calls = []
    def run(argv, **kwargs):
        calls.append(argv)
        return SimpleNamespace(returncode=17 if str(argv[2]).endswith("check-local-safety-live.py") else 0)
    with patch("sys.argv", ["check-server-local", "--self-test"]), patch("subprocess.run", side_effect=run):
        rc = d["main"]()
    assert rc == 17 and len(calls) == 1 and str(calls[0][2]).endswith("check-local-safety-live.py"), "live safety regression is not wired or its exit is swallowed"


def lifecycle_messages_synthetic():
    path = ROOT / "tools" / "check-local-safety-live.py"
    d = runpy.run_path(str(path), run_name="synthetic_lifecycle_diagnostic")
    for step, expected, observed in (("start", b"FIXTURE_READY\\n", b""),
                                      ("report read", ["-I", "a b.py"], ["-I", "a", "b.py"]),
                                      ("escalation", -9, 0), ("canary", b"PONG\\n", b""),
                                      ("reap", True, False)):
        try:
            d["check_state"](step, 123, expected, observed)
        except AssertionError as e:
            text = str(e)
            assert f"step={step}" in text and "pid=123" in text and repr(expected) in text and repr(observed) in text
        else:
            raise AssertionError("state mismatch did not fail")
    for node in ast.walk(ast.parse(path.read_text())):
        if isinstance(node, ast.Assert):
            assert node.msg is not None, f"bare lifecycle assertion at line {node.lineno}"


def main():
    failed = 0
    rows = (("local-cleanup-single-pid", no_groups),
            ("local-cleanup-identity", identities),
            ("local-hosted-framework-form", hosted_framework_form),
            ("local-identity-tail-and-parent", strict_identity_negatives),
            ("local-darwin-argv-adapter-synthetic", darwin_adapter_synthetic),
            ("local-exec-report-binding", exec_report_binding),
            ("local-identity-mismatch-payload-synthetic", mismatch_payload_synthetic),
            ("local-cleanup-reaps", reaps),
            ("local-signal-no-script", lambda: capture_signal("local_signal")),
            ("local-tty-no-trap", lambda: capture_signal("local_tty")),
            ("local-tty-paths", lambda: capture_signal("local_tty", b"/dev/pts/17")),
            ("local-keeper-protocol", keeper_protocol),
            ("local-stdin-closed", stdin_closure),
            ("local-scratch-env", scratch_environment),
            ("local-safety-wired", wired),
            ("local-lifecycle-messages-synthetic", lifecycle_messages_synthetic))
    for name, fn in rows:
        try:
            fn()
            print("PASS " + name, flush=True)
        except Exception as e:
            failed += 1
            print(f"FAIL {name} {type(e).__name__}: {e}", flush=True)
    return min(failed, 100)


if __name__ == "__main__":
    sys.exit(main())
