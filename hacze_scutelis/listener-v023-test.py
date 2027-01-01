"""Devices that introduce themselves to the network, without a real network."""
import runpy
import socket
import struct
import tempfile
from pathlib import Path

here = Path(__file__)
m = runpy.run_path(str(here.with_name("listener-v023.py")))
s = runpy.run_path(str(here.with_name("scanner-v018.py")))
A, B = "00:00:5e:00:53:20", "00:00:5e:00:53:21"
raw = lambda mac: bytes.fromhex(mac.replace(":", ""))

def arp(mac, ip, operation=1, frame_mac=None, head=(1, 0x0800, 6, 4)):
    return (b"\xff" * 6 + raw(frame_mac or mac) + b"\x08\x06" + struct.pack("!HHBBH", *head, operation)
            + raw(mac) + socket.inet_aton(ip) + bytes(6) + socket.inet_aton("192.168.50.1") + bytes(18))

who = m["introduction"]
assert who(arp(A, "192.168.50.20")) == who(arp(A, "192.168.50.20", 2)) == ("192.168.50.20", A)
for bad in (b"", arp(A, "192.168.50.20")[:41], arp(A, "0.0.0.0"), arp(A, "192.168.50.20", 3), arp(A, "192.168.50.20", frame_mac=B),
            arp("01:00:5e:00:53:20", "192.168.50.20"), arp("00:00:00:00:00:00", "192.168.50.20"), arp(A, "192.168.50.20", head=(1, 0x86dd, 6, 4))):
    assert who(bad) is None, bad

clock = [1000000]
home = {"interface": "x", "network": "192.168.50.0/24", "address": "192.168.50.2", "gateway": "192.168.50.1", "mac": ""}
listener = m["Listener"](lambda: home, clock=lambda: clock[0])
assert listener.accept(arp(A, "192.168.50.20"), home) and listener.heard() == {"192.168.50.20": A}
assert not listener.accept(arp(A, "10.0.0.1"), home) and not listener.accept(arp(A, "192.168.50.2"), home)
clock[0] += m["KEEP"]
assert listener.heard() == {}
for i in range(m["MAX_HEARD"] + 40):
    listener.accept(arp("02:00:00:00:%02x:%02x" % (i // 256, i % 256), "10.1.%d.%d" % (i // 250, i % 250 + 1)), dict(home, network="10.1.0.0/16"))
assert len(listener.heard()) == m["MAX_HEARD"]

class Wire:
    def __init__(self, frames):
        self.frames, self.closed = frames, False
    def recv(self, size):
        if not self.frames:
            raise OSError("down")
        frame = self.frames.pop(0)
        if frame is None:
            raise TimeoutError
        return frame
    def close(self):
        self.closed = True
wire, pauses = Wire([None, arp(B, "192.168.50.21")]), []
listener = m["Listener"](lambda: home, opener=lambda name: wire, clock=lambda: clock[0])
listener.run(stop=lambda: bool(pauses), pause=pauses.append)
assert wire.closed and pauses == [m["RETRY"]] and listener.heard() == {"192.168.50.21": B} and not listener.active
def refused(name):
    raise PermissionError
pauses = []
m["Listener"](lambda: home, opener=refused).run(stop=lambda: bool(pauses), pause=pauses.append)
assert pauses == [m["RETRY"]], "without permission it waits quietly"

# A stranger causes one scan; known devices and silence do not.
with tempfile.TemporaryDirectory() as d:
    table, heard, told = {"192.168.50.20": A}, {}, []
    scanner = s["Scanner"](lambda: None, network=lambda: home, probe=lambda n: None, table=lambda i, n: dict(table), makers=lambda macs: {},
                           clock=lambda: clock[0], announce=lambda message, events: told.append(events), heard=lambda: dict(heard))
    heard["192.168.50.21"] = B
    assert not scanner.notice_strangers(d), "off together with automatic scanning"
    s["set_schedule"](d, 24)
    assert not scanner.notice_strangers(d), "nothing to compare with before the first scan"
    heard.clear()
    assert scanner.scan(d) == "ok"
    clock[0] += 60
    heard["192.168.50.20"] = A
    assert not scanner.notice_strangers(d)
    heard["192.168.50.21"] = B
    assert scanner.notice_strangers(d)
    scanner.thread.join(5)
    assert [[e["ip"] for e in events] for events in told] == [["192.168.50.21"]], "found although it did not answer the scan"
    clock[0] += 60
    heard["192.168.50.22"] = "02:00:00:00:00:22"
    assert not scanner.notice_strangers(d), "strangers cannot cause scan after scan"
    clock[0] += s["STRANGER_PAUSE"]
    assert scanner.notice_strangers(d)
    scanner.thread.join(5)
    assert len(told) == 2
print("HACZE SCUTELIS LISTENER TESTS PASSED")
