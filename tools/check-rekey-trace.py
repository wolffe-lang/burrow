#!/usr/bin/env python3
"""Diagnostic trace hook/schema guards; never inspect packet/key payloads."""
import argparse
import hashlib
import json
from pathlib import Path
import re
import sys

ROOT=Path(__file__).resolve().parent.parent
C=json.loads((ROOT/'ci/rekey-trace-contract.json').read_text())
PAT=re.compile(r'^rekey-meta v=1 event=([a-z-]+) t_ns=([0-9]+) type=([0-9]+) len=([0-9]+) tx_next=([0-9]+) rx_next=([0-9]+) epoch=([0-9]+) by_us=([0-9]+) by_server=([0-9]+)$')


def parse(text):
    rows=[]
    for line in text.splitlines():
        if not line.startswith('rekey-meta '): continue
        m=PAT.fullmatch(line)
        if not m or m[1] not in C['events']: raise ValueError('unexpected trace shape/event')
        fields=dict(zip(('t_ns','type','len','tx_next','rx_next','epoch','by_us','by_server'),map(int,m.groups()[1:])))
        if fields['type']>255 or fields['tx_next']>=2**32 or fields['rx_next']>=2**32: raise ValueError('out-of-range metadata')
        rows.append(dict(event=m[1],**fields))
    if any(a['t_ns']>b['t_ns'] for a,b in zip(rows,rows[1:])): raise ValueError('nonmonotonic event timestamps')
    return rows


def hooks():
    transport=(ROOT/'src/transport/transport.lu').read_text()
    client=(ROOT/'src/burrow.lu').read_text()
    assert 'pub fn rekey_trace(' in transport,'missing transport metadata hook'
    for event in C['events']:
        assert '"'+event+'"' in transport+client,'missing hook '+event
    assert client.index('"ping-send-enter"')<client.index('transport.send(mut c, ping)?')<client.index('"ping-send-return"')


def source_unchanged():
    # Each pin is its file with the trace lines removed. A change to either file
    # outside its trace lines moves the pin here, in the same change, and keeps
    # the digest before it below.
    # The client's pin is `~` and the user name from the account's passwd line
    # (burrow#76); before it, after a readable identity file passed over (burrow#72)
    # and the identity-file warning ending in LF (burrow#69), none of which moved
    # the pin, 4f5229a8e31c23d11831bc7ac81fda6c8de478cb8f3bf3029fa0b7ca0953ce5f: the
    # re-ping traffic routine (burrow#18); before it, aab6fbb1f260ea426ef515e7ce553026344e2efb97c4903755ebb79d2dbe7421.
    # The transport's is write_parts and zero-copy on_packet; before it,
    # b47c5501b88e176373dcca344ee80b3c736f4a66f06ec967cac40ac6500336b6: the
    # input-buffer append count (burrow#108); before it,
    # 5d44dd084dfc31446aa78122f56edda11c306a787dda39263a189d5c5be54347:
    # its reads ending where a packet ends, opening where it was read (burrow#86); before it, 8d73ff15f47affb68683632bf62d637086b8f1c82d47eb6099e20e467fe2ff07:
    # its comments without internal ids (burrow#36); before it,
    # b7838725154abf904eac49d7bbae22db1357dd40526f75002caf3e47e5367a98: the queued
    # PONG during its own exchange (burrow#55); before it,
    # fe698cf4d4481ec05bfd1546a3d1e09fb39844e0ee34995371c9b1900c0b0e89.
    # Both files now share the initial connection deadline. Before it the
    # client pin was 6c75313675876021d4f297db4c955b34070054867d3c65f6394079dd9b6d713a
    # and the transport pin was 1249746677582448f261808a643f081f22a34f406cd15a2438a3ccb0af264103.
    expected={'src/burrow.lu':'8182fae9396d3b9cd00f27ddd155f54cbe2b5a8fceb7ed1dc9a176c157334b61',
              'src/transport/transport.lu':'5c109792a8196df1802c885ebdd913bae9fdd9a7312a493a881db5de54b0ea4c'}
    for name,want in expected.items():
        source=(ROOT/name).read_text()
        source=re.sub(r'^// rekey-meta helper begin\n.*?^// rekey-meta helper end\n\n','',source,flags=re.M|re.S)
        source=re.sub(r'^    // rekey-meta pong begin\n.*?^    // rekey-meta pong end\n','',source,flags=re.M|re.S)
        source=re.sub(r'^ +(?:transport\.)?rekey_trace\([^\n]*\)\n','',source,flags=re.M)
        if name.startswith('src/transport/'):
            source=source.replace('use std.env\n','',1)
        got=hashlib.sha256(source.encode()).hexdigest()
        assert got==want,f'non-trace protocol source changed: {name} (sha256 {got} without its trace lines, pinned {want}); a change outside trace lines moves the pin in tools/check-rekey-trace.py'


def gate():
    source=(ROOT/'src/transport/transport.lu').read_text()
    body=source.split('// rekey-meta helper begin\n',1)[1].split('// rekey-meta helper end',1)[0]
    assert 'env.get("'+C['environment']+'")' in body and 'word != "'+C['word']+'"' in body
    assert body.index('word !=')<body.index('time.monotonic_ns()')<body.index('eprint(')
    assert 'c.server' in body,'trace must be client-only'
    assert not re.search(r'\b(?:send_raw|send_packet|read_packet|fill|seal|open|take_keys|sleep|write_bytes|read_bytes)\s*\(',body),'trace hook changes transport IO/state'
    assert not re.search(r'\b(?:payload|secret|session_id|host_k_s|signer|pool|keys|detail|software|host|user)\b',body),'sensitive/non-metadata field in trace helper'


def schema():
    line='rekey-meta v=1 event=ping-send-enter t_ns=1 type=192 len=24 tx_next=4 rx_next=2 epoch=1 by_us=0 by_server=0'
    assert parse(line)[0]['type']==192
    for bad in (line+' payload=forbidden',line.replace('event=ping-send-enter','event=host-name'),line.replace('len=24','len=-1'),line.replace('tx_next=4','tx_next=4294967296'),line.replace('type=192','type=999'),line+'\n'+line.replace('t_ns=1','t_ns=0')):
        try: parse(bad)
        except ValueError: pass
        else: raise AssertionError('invalid metadata accepted')


def main():
    ap=argparse.ArgumentParser(); ap.add_argument('--stderr',type=Path); ap.add_argument('--expect',choices=('on','off'))
    a=ap.parse_args()
    if a.stderr:
        rows=parse(a.stderr.read_text())
        assert a.expect is not None
        if a.expect=='off': assert not rows,'trace output when off'
        else:
            assert rows,'enabled trace has no metadata'
            assert any(r['event']=='ping-send-enter' for r in rows),'no PING entry hook'
        print(json.dumps(dict(trace_rows=len(rows),events=[r['event'] for r in rows])))
        return 0
    failed=0
    for name,fn in (('rekey-trace-hooks',hooks),('rekey-trace-source',source_unchanged),('rekey-trace-gate',gate),('rekey-trace-schema',schema)):
        try: fn(); print('PASS '+name,flush=True)
        except Exception as e: failed+=1; print(f'FAIL {name} {type(e).__name__}: {e}',flush=True)
    return failed


if __name__=='__main__':sys.exit(main())
