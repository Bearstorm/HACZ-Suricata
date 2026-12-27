"""Disposable inline-lab experiment only. No add-on imports this module."""
import ctypes
import json
import os
from pathlib import Path
import runpy
import socket
import subprocess
import sys
import time
from contextlib import ExitStack

HOST = "198.18.0.1"
RIGHT = "198.18.0.2"
OTHER = "198.18.0.4"
MARK = b"HACZ-LAB"
MATCH = 'tcp any any -> any any (msg:"Lab detection"; flow:established; content:"HACZ-LAB"; sid:990010; rev:1;)'
BASE = "drop " + MATCH
# Deliberately simple synthetic rules, not a translator for arbitrary feeds.
CASES = {
    "pass": 'pass ip 198.18.0.1 any <> any any (sid:990011; rev:1;)\n' + BASE,
    "detect": "alert " + MATCH + '\ndrop tcp !198.18.0.1 any -> !198.18.0.1 any (msg:"Lab enforcement"; flow:established; content:"HACZ-LAB"; sid:990012; rev:1;)',
}

def endpoint(ns, address, stack):
    # A socket stays in its creation namespace. Restore the caller immediately.
    libc = ctypes.CDLL(None, use_errno=True)
    def enter(fd):
        if libc.setns(fd, 0x40000000):
            raise OSError(ctypes.get_errno(), "setns")
    with open("/proc/self/ns/net","rb") as original, open("/run/netns/"+ns,"rb") as target:
        enter(target.fileno())
        try:
            sock = stack.enter_context(socket.socket())
        finally:
            enter(original.fileno())
    sock.settimeout(4)
    sock.bind((address,0))
    return sock

def connect(left, reverse, stack):
    server = endpoint("haczright", RIGHT, stack)
    server.listen(1)
    client = endpoint("haczleft", left, stack)
    client.connect(server.getsockname())
    peer = stack.enter_context(server.accept()[0])
    peer.settimeout(4)
    sender, receiver = (peer,client) if reverse else (client,peer)
    sender.sendall(b"hello")
    assert receiver.recv(5,socket.MSG_WAITALL)==b"hello"
    return sender,receiver

def measure(root, case, direction, phase, pair):
    sender, receiver = pair
    eve = root/"eve.json"
    offset = eve.stat().st_size
    payload = MARK + (b"2" if phase in ("previously-blocked","revoked-existing") else b"1")
    sender.sendall(payload)
    receiver.settimeout(1.2)
    try:
        delivered = receiver.recv(len(payload),socket.MSG_WAITALL)==payload
    except socket.timeout:
        delivered = False
    time.sleep(1.2)
    actions = set()
    with eve.open("rb") as events:
        events.seek(offset)
        for line in events:
            if not line.endswith(b"\n"):
                continue
            e = json.loads(line)
            if (e.get("src_port"),e.get("dest_port")) != (sender.getsockname()[1],receiver.getsockname()[1]):
                continue
            a = e.get("alert",{})
            if a.get("signature_id") in (990010,990012) or a.get("signature","").startswith("HACZ SID 990010 "):
                actions.add((a["signature_id"],a.get("action"),e.get("verdict",{}).get("action")))
    print("PROBE",case,direction,phase,"delivered",delivered,"EVE",sorted(actions),flush=True)
    return delivered,actions

def main(root):
    assert Path("/run/netns/haczips").exists() and root.resolve().parent==Path("/tmp")
    rules = root/"test.rules"
    previous = rules.read_text()
    compiler=runpy.run_path(str(Path(__file__).with_name("ips-rule-policy.py")))
    hosts=[dict(kind="bypass_ip",ip=ip,sid=None,reason="lab",fingerprint=None)
           for ip in (HOST,"2001:db8::1")]
    CASES["compiled"],stale=compiler["render_exception_policy"](
        BASE,{990010:compiler["fingerprint"](BASE)},hosts)
    assert not stale
    reload_rules = runpy.run_path(str(Path(__file__).with_name("ips-emergency.py")))["reload"]
    def load(content):
        candidate = root/"experiment.rules"
        candidate.write_text(content+"\n")
        subprocess.run(["suricata","-T","-c",str(root/"config.yaml"),"-S",str(candidate),"-l",str(root)],
                       check=True,timeout=60)
        os.replace(candidate,rules)
        reload_rules(root/"command.sock")
    try:
        for case,policy in CASES.items():
            load(BASE)
            with ExitStack() as stack:
                before = [connect(HOST,reverse,stack) for reverse in (False,True)]
                prior = connect(HOST,False,stack)
                ok,alerts = measure(root,case,"src","before",prior)
                assert not ok and any(a[1]=="blocked" for a in alerts)
                load(policy)
                measure(root,case,"src","previously-blocked",prior)
                during = []
                for i,direction in enumerate(("src","dst")):
                    ok,alerts=measure(root,case,direction,"established",before[i])
                    if case=="compiled":
                        assert ok and len(alerts)==1 and next(iter(alerts))[1]=="allowed"
                    fresh = connect(HOST,bool(i),stack)
                    during.append(fresh)
                    ok,alerts = measure(root,case,direction,"new",fresh)
                    if case=="compiled":
                        assert ok and len(alerts)==1 and next(iter(alerts))[1]=="allowed"
                    if case=="detect":
                        assert ok and any(a[:2]==(990010,"allowed") for a in alerts)
                ok,alerts = measure(root,case,"other","control",connect(OTHER,False,stack))
                assert not ok and any(a[1]=="blocked" for a in alerts)
                load(BASE)
                for i,direction in enumerate(("src","dst")):
                    ok,alerts=measure(root,case,direction,"revoked-existing",during[i])
                    if case=="compiled":
                        assert not ok and any(a[1]=="blocked" for a in alerts)
                    ok,alerts = measure(root,case,direction,"revoked-new",connect(HOST,bool(i),stack))
                    assert not ok and any(a[1]=="blocked" for a in alerts)
    finally:
        load(previous)

if __name__=="__main__":
    main(Path(sys.argv[1]))
