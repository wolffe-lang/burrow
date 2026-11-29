#!/usr/bin/env python3
"""check-rekey-crossing — force a PING across a re-exchange the server started.

    python3 -I tools/check-rekey-crossing.py --self-test
    tools/in-container python3 -I tools/check-rekey-crossing.py --tier release --mode forced --index 0

The client is the committed binary of the tier (target/<tier>/burrow),
unmodified, run with the rekey-by-server row's argv against the pinned sshd
with the row's configuration. A loopback relay sits between them and forwards
every byte unmodified and in order, keeping byte counts only
(ci/rekey-crossing-contract.json):

  pass    no hold;
  early   server-to-client bytes are held from the client's authentication
          line and released once the server logs its re-exchange KEXINIT, so
          the client meets the re-exchange before its PING;
  forced  the same hold, released only after the client's metadata trace
          reports that its PING send returned, so the PING crosses the
          server's KEXINIT on every run.

The verdict is the row's own: the PONG must come back. Exit 0 is a pass, 1
the expected red (the 30000 ms no-bytes timeout after a completed
re-exchange, no PONG), 2 anything else, including a run whose witness shows
the schedule was not the one asked for. Evidence goes to
target/evidence/rekey-crossing/<tier>/<mode>/<index>/: the client's stdout
and stderr, the server log, and outcome.json. No key file, relay buffer or
packet payload is kept; keys are made and removed inside the run's scratch.
"""
import argparse
import copy
import hashlib
import importlib.machinery
import importlib.util
import json
import os
from pathlib import Path
import re
import select
import socket
import subprocess
import sys
import tempfile
import time

ROOT = Path(__file__).resolve().parent.parent
CONTRACT = ROOT / "ci/rekey-crossing-contract.json"
MODES = ("pass", "early", "forced")
AUTH_LINE = b"debug1: Authentication succeeded ("
PING_RETURN = b"rekey-meta v=1 event=ping-send-return "
KEX_SENT = "debug1: SSH2_MSG_KEXINIT sent"
KEX_RECEIVED = "debug1: SSH2_MSG_KEXINIT received"
IGNORE_READ = "debug3: receive packet: type 2"
READ_RESET = re.compile(r"^debug1: ssh_packet_read_poll2: resetting read seqnr (\d+)$")
SEND_RESET = re.compile(r"^debug1: ssh_packet_send2_wrapped: resetting send seqnr (\d+)$")
OUT_AT_NEWKEYS = re.compile(r"^debug1: ssh_set_newkeys: rekeying out, .* output (\d+) bytes \d+ blocks$")
TRANSFERRED = re.compile(r"^Transferred: sent (\d+), received (\d+) bytes$")
TIMEOUT_LINE = "burrow: timeout: no bytes from the server within 30000 ms"


def load(name, path):
    loader = importlib.machinery.SourceFileLoader(name, str(path))
    spec = importlib.util.spec_from_loader(name, loader)
    module = importlib.util.module_from_spec(spec)
    loader.exec_module(module)
    return module


def sha256(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


# ---- witnesses: what each endpoint's own log says happened ----------------------------
def client_forced(trace):
    """The first PING went out in epoch 1, before the client met any
    re-exchange the server started; the very next event is that re-exchange
    (nothing sent in between), and it completes. Returns that PING's tx_next.
    Amended: further PING sends may follow the crossed exchange."""
    names = [e["event"] for e in trace]
    assert "ping-send-enter" in names and "ping-send-return" in names, "no PING send"
    at = names.index("ping-send-return")
    ret = trace[at]
    assert names.index("ping-send-enter") == at - 1, "PING send events not adjacent"
    assert ret["epoch"] == 1 and ret["by_server"] == 0 and ret["by_us"] == 0, "PING not in epoch 1"
    assert not any(e["event"] == "rekey-enter" and e["by_server"] > 0 for e in trace[:at]), \
        "the server's re-exchange reached the client before the PING"
    assert at + 1 < len(trace), "no event after the PING"
    nxt = trace[at + 1]
    assert nxt["event"] == "rekey-enter" and nxt["by_server"] == 1 and nxt["epoch"] == 1, \
        "the next event is not the server's re-exchange"
    assert nxt["tx_next"] == ret["tx_next"], "the client sent a packet between the PING and the re-exchange"
    assert any(e["event"] == "rekey-complete" and e["epoch"] == 2 for e in trace[at + 1:]), \
        "the re-exchange did not complete"
    return ret["tx_next"]


def client_early(trace):
    """The client met the server's first re-exchange before its first PING."""
    names = [e["event"] for e in trace]
    assert "ping-send-enter" in names, "no PING send"
    first = next((i for i, e in enumerate(trace) if e["event"] == "rekey-enter" and e["by_server"] >= 1), None)
    assert first is not None and first < names.index("ping-send-enter"), \
        "the PING did not follow the server's re-exchange"


def server_epoch(log, k):
    """The server's own record of its k-th re-exchange after authentication:
    the KEXINIT it sent, the IGNOREs it read before the client's KEXINIT, the
    read and send sequence numbers it reset at that exchange's NEWKEYS, and
    its output byte count then and at close."""
    lines = [ln.rstrip() for ln in log.splitlines()]
    sent = [i for i, ln in enumerate(lines) if ln == KEX_SENT]
    obs = dict(kexinit_sent_after_auth=len(sent), ignores_between=None, read_reset=None, send_reset=None,
               output_at_newkeys=None, output_at_close=None)
    for ln in lines:
        m = TRANSFERRED.match(ln)
        if m:
            obs["output_at_close"] = int(m[1])
    if not 1 <= k <= len(sent):
        return obs
    start = sent[k - 1]
    received = next((i for i in range(start + 1, len(lines)) if lines[i] == KEX_RECEIVED), None)
    if received is None:
        return obs
    obs["ignores_between"] = sum(1 for ln in lines[start + 1:received] if ln == IGNORE_READ)
    for ln in lines[received + 1:]:
        for key, pattern in (("read_reset", READ_RESET), ("send_reset", SEND_RESET),
                             ("output_at_newkeys", OUT_AT_NEWKEYS)):
            m = pattern.match(ln)
            if m and obs[key] is None:
                obs[key] = int(m[1])
    return obs


def server_observations(log):
    """The forced schedule's one server re-exchange."""
    obs = server_epoch(log, 1)
    if obs["kexinit_sent_after_auth"] != 1:
        obs.update(ignores_between=None, read_reset=None, send_reset=None, output_at_newkeys=None)
    return obs


def crossings(trace, log):
    """Amended witness, every mode: each PING send, and whether it crossed a
    re-exchange the server started. Crossed: the client's next trace event is
    that re-exchange's rekey-enter at the same tx_next. Confirmed: the server
    reset its read sequence at the end of that exchange to the PING's tx_next
    plus three, so it read the PING in that epoch, before the client's KEXINIT."""
    out = []
    for i, e in enumerate(trace):
        if e["event"] != "ping-send-return":
            continue
        nxt = trace[i + 1] if i + 1 < len(trace) else None
        crossed = bool(nxt and nxt["event"] == "rekey-enter" and nxt["by_server"] == e["by_server"] + 1
                       and nxt["tx_next"] == e["tx_next"])
        k = nxt["by_server"] if crossed else None
        confirmed = crossed and server_epoch(log, k)["read_reset"] == e["tx_next"] + 3
        out.append(dict(epoch=e["epoch"], tx_next=e["tx_next"], crossed=crossed, server_rekey=k,
                        server_confirmed=confirmed))
    return out


def server_forced(obs, ping_tx_next):
    """The server sent its KEXINIT, then read at least one IGNORE, so the PING
    (sent after every IGNORE) reached it after its KEXINIT; and it counted the
    PING, the client's KEXINIT, ECDH_INIT and NEWKEYS in that epoch."""
    assert obs["kexinit_sent_after_auth"] == 1, "not exactly one server re-exchange"
    assert obs["ignores_between"] is not None and obs["ignores_between"] >= 1, \
        "no IGNORE read after the server's KEXINIT"
    assert obs["read_reset"] == ping_tx_next + 3, "the server's read sequence does not place the PING in epoch 1"


def relay_ok(relay, mode):
    names = [e["event"] for e in relay["events"]]
    c = relay["counts"]
    assert relay["error"] is None, relay["error"]
    if mode == "pass":
        assert names == [], "the pass control held bytes"
    else:
        assert names == ["armed", "released"], "hold not armed then released"
        armed, released = relay["events"]
        assert armed["t_ns"] <= released["t_ns"]
        if mode == "forced":
            assert released["held"] > 0, "nothing held when the PING returned"
            assert released["after_ping_return"], "released before the PING returned"
        else:
            assert not released["after_ping_return"], "early control released after the PING"
    assert c["held"] == 0, "bytes still held"
    assert relay["undelivered_to_server"] == 0, "client bytes left undelivered"
    assert c["client_received"] == c["client_forwarded"], "client bytes not all delivered"
    assert c["server_received"] == c["server_forwarded"] + c["undelivered_to_client"], "server bytes unaccounted"
    assert c["undelivered_to_client"] == 0 or relay["client_exited_first"], "server bytes dropped while the client ran"


def classify(returncode, stderr, trace, witness_error):
    auth = "debug1: Authentication succeeded (publickey)." in stderr
    pong = "PONG received" in stderr and any(e["event"] == "pong-receipt" for e in trace)
    if witness_error:
        return "harness-failure"
    if returncode == 0 and auth and pong:
        return "pass"
    names = [e["event"] for e in trace]
    after = names.index("ping-send-return") + 1 if "ping-send-return" in names else len(names)
    completed = any(e["event"] == "rekey-complete" for e in trace[after:])
    if returncode == 255 and auth and not pong and TIMEOUT_LINE in stderr and completed:
        return "matching-red"
    return "other-failure"


# ---- the relay -----------------------------------------------------------------------
def stop_owned(proc, expected):
    """Signal this one recorded child, after reading its command line."""
    if proc.poll() is not None:
        return
    argv0 = (Path("/proc") / str(proc.pid) / "cmdline").read_bytes().split(b"\0")[0]
    assert proc.pid > 1 and argv0 == os.fsencode(str(expected)), "owned PID identity changed"
    proc.terminate()
    try:
        proc.wait(timeout=10)
    except subprocess.TimeoutExpired:
        proc.kill()
        proc.wait(timeout=5)


def relay_run(argv, env, listener, upstream_port, server_log, mode, outer_s, barrier_s):
    events, err, out = [], bytearray(), bytearray()
    counts = dict(client_received=0, client_forwarded=0, server_received=0, server_forwarded=0, held=0,
                  undelivered_to_client=0)
    to_server, to_client, held = bytearray(), bytearray(), bytearray()
    st = dict(hold=False, armed_ns=None, kex_sent=0, log_pos=0, log_rest=b"")
    proc = subprocess.Popen(argv, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=env)
    pipes = {proc.stderr.fileno(): err, proc.stdout.fileno(): out}
    for fd in pipes:
        os.set_blocking(fd, False)
    client = up = None
    client_eof = up_eof = client_shut = up_shut = client_dead = False
    deadline = time.monotonic() + outer_s
    error = None

    def event(name, **fields):
        events.append(dict(event=name, t_ns=time.monotonic_ns(), **fields))

    def drain():
        for fd in list(pipes):
            while True:
                try:
                    chunk = os.read(fd, 65536)
                except BlockingIOError:
                    break
                if not chunk:
                    del pipes[fd]
                    break
                (err if fd == proc.stderr.fileno() else out).extend(chunk)
        if mode != "pass" and st["armed_ns"] is None and AUTH_LINE in err:
            st["hold"], st["armed_ns"] = True, time.monotonic_ns()
            event("armed", client_forwarded=counts["client_forwarded"], server_forwarded=counts["server_forwarded"],
                  kexinit_sent_after_auth=st["kex_sent"])

    def poll_log():
        with open(server_log, "rb") as f:
            f.seek(st["log_pos"])
            data = f.read()
        st["log_pos"] += len(data)
        *whole, st["log_rest"] = (st["log_rest"] + data).split(b"\n")
        st["kex_sent"] += sum(1 for ln in whole if ln.rstrip() == KEX_SENT.encode())

    def maybe_release():
        if not st["hold"]:
            return
        poll_log()
        returned = PING_RETURN in err
        if st["kex_sent"] >= 1 and (mode == "early" or returned):
            event("released", held=len(held), after_ping_return=returned, kexinit_sent_after_auth=st["kex_sent"])
            to_client.extend(held)
            held.clear()
            st["hold"] = False
        elif time.monotonic_ns() - st["armed_ns"] > barrier_s * 10**9:
            raise TimeoutError(f"{barrier_s} s barrier: kexinit_sent={st['kex_sent']} ping_returned={returned}")

    try:
        while True:
            if time.monotonic() >= deadline:
                raise TimeoutError(f"the row's {outer_s} s outer bound")
            drain()
            maybe_release()
            if proc.poll() is not None and not pipes:
                client_dead = True
                break
            reads = list(pipes)
            if client is None:
                reads.append(listener)
            if client is not None and not client_eof:
                reads.append(client)
            if up is not None and not up_eof:
                reads.append(up)
            writes = [s for s, q in ((up, to_server), (client, to_client)) if s is not None and q]
            r, w, _ = select.select(reads, writes, [], 0.005)
            for s in r:
                if s is listener:
                    client, _ = listener.accept()
                    up = socket.create_connection(("127.0.0.1", upstream_port), timeout=5)
                    client.setblocking(False)
                    up.setblocking(False)
                elif s is client:
                    data = client.recv(65536)
                    if not data:
                        client_eof = True
                    else:
                        counts["client_received"] += len(data)
                        drain()  # the authentication line precedes every traffic byte
                        to_server.extend(data)
                elif s is up:
                    data = up.recv(65536)
                    if not data:
                        up_eof = True
                    else:
                        counts["server_received"] += len(data)
                        (held if st["hold"] else to_client).extend(data)
            for s in w:
                queue = to_server if s is up else to_client
                try:
                    n = s.send(queue)
                except (BrokenPipeError, ConnectionResetError):
                    if s is client:
                        client_eof = True
                        counts["undelivered_to_client"] += len(to_client)
                        to_client.clear()
                        continue
                    raise
                del queue[:n]
                counts["client_forwarded" if s is up else "server_forwarded"] += n
            if client_eof and not to_server and up is not None and not up_shut:
                up.shutdown(socket.SHUT_WR)
                up_shut = True
            if up_eof and not to_client and not st["hold"] and client is not None and not client_shut and not client_eof:
                client.shutdown(socket.SHUT_WR)
                client_shut = True
        # The client is gone: deliver what it sent last (its DISCONNECT), briefly.
        end = time.monotonic() + 1
        while to_server and up is not None and time.monotonic() < end:
            _, w, _ = select.select([], [up], [], 0.05)
            if w:
                try:
                    n = up.send(to_server)
                except (BrokenPipeError, ConnectionResetError):
                    break
                del to_server[:n]
                counts["client_forwarded"] += n
        counts["undelivered_to_client"] += len(to_client)
        proc.wait(timeout=5)
    except Exception as exc:  # a broken forcing is a harness failure, reported as such
        error = f"{type(exc).__name__}: {exc}"
    finally:
        stop_owned(proc, argv[0])
        for s in (client, up):
            if s is not None:
                s.close()
        drain()
        proc.stdout.close()
        proc.stderr.close()
    counts["held"] = len(held)
    return dict(returncode=proc.returncode, events=events, counts=counts, error=error,
                client_exited_first=client_dead, undelivered_to_server=len(to_server),
                stderr=err.decode(errors="replace"), stdout=out.decode(errors="replace"))


def run(tier, mode, index):
    contract = json.loads(CONTRACT.read_text())
    assert contract["receive_timeout_ms"] == 30000 and contract["outer_timeout_seconds"] == 120
    assert contract["traffic"] == "256K" and contract["server_rekey_limit"] == "32K" and contract["retries"] == 0
    assert tier in contract["tiers"] and 0 <= index < contract["samples_per_tier"][mode]
    dest = ROOT / "target/evidence/rekey-crossing" / tier / mode / f"{index:03d}"
    dest.mkdir(parents=True, exist_ok=False)  # never a second take of one sample
    binary = ROOT / "target" / tier / "burrow"
    row = load("crossing_row", ROOT / "tools/check-transport")
    oracle = row.oraclelib
    trace_parser = load("crossing_trace", ROOT / "tools/check-rekey-trace.py")
    oracle.require_oracle()
    private = ROOT / "target/rekey-crossing-private"
    private.mkdir(mode=0o711, exist_ok=True)
    private.chmod(0o711)
    t0 = time.monotonic()
    with tempfile.TemporaryDirectory(prefix=f"{tier}-{mode}-{index}-", dir=private) as directory:
        work = Path(directory)
        work.chmod(0o711)
        home, tmp = work / "home", work / "tmp"
        home.mkdir()
        tmp.mkdir()
        os.environ.update(SHELL="/bin/sh", HOME=str(home), TMPDIR=str(tmp), LC_ALL="C")
        key = work / "client" / "id_client"
        key.parent.mkdir(mode=0o700)
        oracle.keygen(key, "ed25519", comment="rekey-crossing-client")
        with oracle.Sshd(work / "sshd", row.NONE_OK + ["RekeyLimit 32K"], authorized=[str(key) + ".pub"]) as server:
            listener = socket.socket()
            listener.bind(("127.0.0.1", 0))
            listener.listen(1)
            port = listener.getsockname()[1]
            # The host key line names the relay's port; the key is the server's.
            known = work / "known_hosts"
            known.write_text(server.known_hosts_line().replace(f"]:{server.port} ", f"]:{port} ", 1))
            argv = [str(binary), "-v", "-F", "none", "-o", f"UserKnownHostsFile={known}", "-p", str(port),
                    "-i", str(key), "-l", "burrowtest", "--test-traffic=256K", "127.0.0.1", "true"]
            env = {"PATH": "/usr/bin:/bin", "HOME": str(home), "SHELL": "/bin/sh", "TMPDIR": str(tmp),
                   "BURROW_REKEY_TRACE": "metadata-v1"}
            try:
                relay = relay_run(argv, env, listener, server.port, server.dir / "sshd.log", mode,
                                  contract["outer_timeout_seconds"], contract["barrier_timeout_seconds"])
            finally:
                listener.close()
        log = server.log_text()
        reaped = server.proc.poll() is not None
    stderr, stdout = relay.pop("stderr"), relay.pop("stdout")
    if any("PRIVATE KEY" in text for text in (stderr, stdout, log)):
        raise RuntimeError("REFUSED a private key appeared in a stream; nothing kept")
    (dest / "client.stderr").write_text(stderr)
    (dest / "client.stdout").write_text(stdout)
    (dest / "server.log").write_text(log)
    trace = trace_parser.parse(stderr)
    obs = server_observations(log)
    cross = crossings(trace, log)
    forced_accepts = None
    if mode != "forced":
        try:  # a live negative control for the forced witness
            server_forced(obs, client_forced(trace))
            forced_accepts = True
        except (AssertionError, ValueError):
            forced_accepts = False
    witness_error = None
    try:
        relay_ok(relay, mode)
        assert all(x["server_confirmed"] for x in cross if x["crossed"]), \
            "the server log does not confirm a crossing the client trace shows"
        if mode == "forced":
            server_forced(obs, client_forced(trace))
        elif mode == "early":
            client_early(trace)
            assert forced_accepts is False, "the forced witness accepted the early control"
    except (AssertionError, ValueError) as exc:
        witness_error = f"{type(exc).__name__}: {exc}"
    # Amended: a control whose PING crossed a later re-exchange on its own is a
    # natural crossing, judged as a crossing sample, never as the uncrossed path.
    natural = mode != "forced" and any(x["crossed"] for x in cross)
    verdict = classify(relay["returncode"], stderr, trace, witness_error)
    outcome = dict(tier=tier, mode=mode, index=index, binary=str(binary.relative_to(ROOT)), binary_sha256=sha256(binary),
                   contract_sha256=sha256(CONTRACT), classification=verdict, returncode=relay["returncode"],
                   witness_error=witness_error, forced_witness_accepts=forced_accepts, relay=relay,
                   crossings=cross, natural_crossing=natural,
                   server=obs, trace_events=trace, server_reaped=reaped,
                   authenticated="debug1: Authentication succeeded (publickey)." in stderr,
                   pong="PONG received" in stderr, timeout_line=TIMEOUT_LINE in stderr,
                   newkeys_received=stderr.count("debug1: SSH2_MSG_NEWKEYS received"),
                   seconds=round(time.monotonic() - t0, 3), scratch_removed=not work.exists())
    (dest / "outcome.json").write_text(json.dumps(outcome, sort_keys=True, indent=2) + "\n")
    print(f"{verdict.upper()} rekey-crossing tier={tier} mode={mode} index={index} exit={relay['returncode']} "
          f"seconds={outcome['seconds']} held={relay['events'][-1].get('held', 0) if relay['events'] else 0} "
          f"server_out_newkeys={obs['output_at_newkeys']} server_out_close={obs['output_at_close']} "
          f"pings={len(cross)} crossed={sum(1 for x in cross if x['crossed'])} natural_crossing={natural} "
          f"scratch_removed={outcome['scratch_removed']}", flush=True)
    if witness_error:
        print(f"WITNESS {witness_error}", flush=True)
    return {"pass": 0, "matching-red": 1}.get(verdict, 2)


# ---- self-test: the witnesses and classifier against transcripts of their own --------
def _ev(event, epoch, tx, by_server, rx=0, by_us=0, t=0):
    return dict(event=event, t_ns=t, type=0, len=0, tx_next=tx, rx_next=rx, epoch=epoch, by_us=by_us,
                by_server=by_server)


FORCED_TRACE = [_ev("rekey-enter", 0, 0, 0), _ev("rekey-complete", 1, 0, 0), _ev("ping-send-enter", 1, 258, 0),
                _ev("ping-send-return", 1, 259, 0), _ev("rekey-enter", 1, 259, 1), _ev("rekey-complete", 2, 0, 1)]
EARLY_TRACE = [_ev("rekey-enter", 0, 0, 0), _ev("rekey-complete", 1, 0, 0), _ev("rekey-enter", 1, 40, 1),
               _ev("rekey-complete", 2, 0, 1), _ev("ping-send-enter", 2, 219, 1), _ev("ping-send-return", 2, 220, 1),
               _ev("pong-receipt", 2, 220, 1)]
FORCED_LOG = "\n".join([
    "debug1: SSH2_MSG_KEXINIT sent [preauth]", "debug1: SSH2_MSG_KEXINIT received [preauth]",
    "debug3: receive packet: type 2", KEX_SENT, IGNORE_READ, IGNORE_READ, KEX_RECEIVED,
    "debug1: ssh_packet_send2_wrapped: resetting send seqnr 7",
    "debug1: ssh_set_newkeys: rekeying out, input 269964 bytes 18965 blocks, output 6200 bytes 148 blocks",
    "debug1: ssh_packet_read_poll2: resetting read seqnr 262",
    "Transferred: sent 6200, received 269976 bytes", ""])
# After the repair: a second PING once the crossed exchange completes, and its PONG.
REPAIRED_TRACE = FORCED_TRACE + [_ev("ping-send-enter", 2, 0, 1), _ev("ping-send-return", 2, 1, 1),
                                 _ev("pong-receipt", 2, 1, 1)]
# A control that met the first re-exchange before its PING, whose PING then
# crossed the second on its own.
NATURAL_TRACE = [_ev("rekey-enter", 0, 0, 0), _ev("rekey-complete", 1, 0, 0), _ev("rekey-enter", 1, 40, 1),
                 _ev("rekey-complete", 2, 0, 1), _ev("ping-send-enter", 2, 218, 1), _ev("ping-send-return", 2, 219, 1),
                 _ev("rekey-enter", 2, 219, 2), _ev("rekey-complete", 3, 0, 2)]
NATURAL_LOG = "\n".join([
    "debug1: SSH2_MSG_KEXINIT sent [preauth]", KEX_SENT, IGNORE_READ, KEX_RECEIVED,
    "debug1: ssh_packet_read_poll2: resetting read seqnr 43", KEX_SENT, IGNORE_READ, KEX_RECEIVED,
    "debug1: ssh_packet_send2_wrapped: resetting send seqnr 3",
    "debug1: ssh_set_newkeys: rekeying out, input 1 bytes 1 blocks, output 7412 bytes 148 blocks",
    "debug1: ssh_packet_read_poll2: resetting read seqnr 222", "Transferred: sent 7412, received 1 bytes", ""])
RELAY = dict(error=None, client_exited_first=True, undelivered_to_server=0,
             events=[dict(event="armed", t_ns=1), dict(event="released", t_ns=2, held=1100, after_ping_return=True)],
             counts=dict(client_received=270000, client_forwarded=270000, server_received=7000,
                         server_forwarded=7000, held=0, undelivered_to_client=0))


def _rejects(check, *args):
    try:
        check(*args)
    except (AssertionError, ValueError, KeyError):
        return True
    return False


def self_test():
    obs = server_observations(FORCED_LOG)
    assert obs == dict(kexinit_sent_after_auth=1, ignores_between=2, read_reset=262, send_reset=7,
                       output_at_newkeys=6200, output_at_close=6200), obs
    server_forced(obs, client_forced(FORCED_TRACE))
    client_early(EARLY_TRACE)
    assert _rejects(client_forced, EARLY_TRACE), "forced witness accepted an early run"
    relay_ok(RELAY, "forced")
    bad_traces = []
    for at, field, value in ((3, "epoch", 2), (3, "by_server", 1), (4, "event", "rekey-complete"),
                             (4, "tx_next", 260), (4, "by_server", 2), (5, "epoch", 3), (2, "event", "rekey-enter")):
        t = copy.deepcopy(FORCED_TRACE)
        t[at][field] = value
        bad_traces.append(t)
    bad_traces.append(FORCED_TRACE[:4])
    bad_traces.append(FORCED_TRACE[:2] + [_ev("rekey-enter", 1, 40, 1)] + FORCED_TRACE[2:])
    bad_traces.append(FORCED_TRACE[:4] + [_ev("ping-send-enter", 1, 259, 0), _ev("ping-send-return", 1, 260, 0)]
                      + FORCED_TRACE[4:])
    # Amended witnesses: the repaired client's second PING keeps the forced
    # witness; every crossing, natural or forced, needs the server's count.
    server_forced(obs, client_forced(REPAIRED_TRACE))
    assert crossings(REPAIRED_TRACE, FORCED_LOG) == [
        dict(epoch=1, tx_next=259, crossed=True, server_rekey=1, server_confirmed=True),
        dict(epoch=2, tx_next=1, crossed=False, server_rekey=None, server_confirmed=False)]
    assert crossings(EARLY_TRACE, FORCED_LOG)[0]["crossed"] is False
    assert crossings(NATURAL_TRACE, NATURAL_LOG) == [
        dict(epoch=2, tx_next=219, crossed=True, server_rekey=2, server_confirmed=True)]
    assert crossings(NATURAL_TRACE, NATURAL_LOG.replace("seqnr 222", "seqnr 221"))[0]["server_confirmed"] is False
    assert crossings(NATURAL_TRACE, NATURAL_LOG.replace(KEX_SENT + "\n" + IGNORE_READ, IGNORE_READ, 1)
                     )[0]["server_confirmed"] is False
    client_early(NATURAL_TRACE)  # the frozen early witness accepted this; the crossing list now names it
    assert _rejects(client_forced, NATURAL_TRACE)
    assert classify(0, "debug1: Authentication succeeded (publickey).\nburrow: traffic: ... PONG received\n",
                    REPAIRED_TRACE, None) == "pass"
    for t in bad_traces:
        assert _rejects(client_forced, t), f"forced client witness accepted {t}"
    for text in (FORCED_LOG.replace(KEX_SENT + "\n", KEX_SENT + "\n" + KEX_SENT + "\n", 1),
                 FORCED_LOG.replace(KEX_SENT + "\n" + IGNORE_READ + "\n" + IGNORE_READ + "\n", KEX_SENT + "\n", 1),
                 FORCED_LOG.replace("read seqnr 262", "read seqnr 261"),
                 FORCED_LOG.replace("debug1: ssh_packet_read_poll2: resetting read seqnr 262\n", ""),
                 FORCED_LOG.replace(KEX_RECEIVED + "\n", "")):
        assert _rejects(server_forced, server_observations(text), 259), "forced server witness accepted a bad log"
    assert _rejects(client_early, FORCED_TRACE), "early witness accepted a forced run"
    for mutate in (lambda r: r.update(error="TimeoutError: barrier"),
                   lambda r: r.update(events=r["events"][:1]),
                   lambda r: r.update(events=list(reversed(r["events"]))),
                   lambda r: r["events"][1].update(held=0),
                   lambda r: r["events"][1].update(after_ping_return=False),
                   lambda r: r["counts"].update(held=5),
                   lambda r: r.update(undelivered_to_server=10),
                   lambda r: r["counts"].update(client_forwarded=269999),
                   lambda r: r["counts"].update(server_forwarded=6999),
                   lambda r: (r["counts"].update(server_forwarded=6000, undelivered_to_client=1000),
                              r.update(client_exited_first=False))):
        r = copy.deepcopy(RELAY)
        mutate(r)
        assert _rejects(relay_ok, r, "forced"), f"relay witness accepted {r}"
    early = copy.deepcopy(RELAY)
    early["events"][1].update(after_ping_return=False)
    relay_ok(early, "early")
    assert _rejects(relay_ok, RELAY, "early") and _rejects(relay_ok, RELAY, "pass")
    plain = copy.deepcopy(RELAY)
    plain["events"] = []
    relay_ok(plain, "pass")
    ok = "debug1: Authentication succeeded (publickey).\n"
    red = ok + TIMEOUT_LINE + "\n"
    assert classify(255, red, FORCED_TRACE, None) == "matching-red"
    assert classify(255, red, FORCED_TRACE, "AssertionError: x") == "harness-failure"
    assert classify(255, red, FORCED_TRACE[:4], None) == "other-failure"
    assert classify(255, ok + "burrow: closed: the server closed the connection\n", FORCED_TRACE, None) == "other-failure"
    assert classify(0, ok + "burrow: traffic: ... PONG received\n", EARLY_TRACE, None) == "pass"
    assert classify(0, ok + "burrow: traffic: ... PONG received\n", FORCED_TRACE, None) == "other-failure"
    contract = json.loads(CONTRACT.read_text())
    assert tuple(contract["modes"]) == MODES and set(contract["samples_per_tier"]) == set(MODES)
    print("PASS rekey-crossing-witnesses-and-classifier", flush=True)


if __name__ == "__main__":
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--self-test", action="store_true")
    ap.add_argument("--tier", choices=("native", "release"))
    ap.add_argument("--mode", choices=MODES)
    ap.add_argument("--index", type=int, default=0)
    args = ap.parse_args()
    if args.self_test:
        self_test()
    else:
        if not args.tier or not args.mode:
            ap.error("--tier and --mode are required")
        try:
            code = run(args.tier, args.mode, args.index)
        except BaseException as exc:  # never let a crash read as the expected red (1)
            print(f"HARNESS {type(exc).__name__}: {exc}", flush=True)
            code = 2
        sys.exit(code)
