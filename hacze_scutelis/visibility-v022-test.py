"""What the capture sees, and the first steps on the Overview."""
import html
import json
import re
import runpy
import sqlite3
import tempfile
import time
from datetime import datetime, timezone
from pathlib import Path

here = Path(__file__)
v = runpy.run_path(str(here.with_name("visibility-v022.py")))
guide = runpy.run_path(str(here.with_name("setup-guide-v022.py")))
collector = runpy.run_path(str(here.with_name("incremental-collector-v011.py")))
ME, now = "192.168.50.2", time.time()
own = frozenset((ME, "127.0.0.1"))

def flow(source, destination, there=3, back=3, age=60):
    return {"event_type": "flow", "timestamp": datetime.fromtimestamp(now - age, timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%f%z"),
            "src_ip": source, "dest_ip": destination, "flow": {"pkts_toserver": there, "pkts_toclient": back}}

seen = lambda *a, **k: v["seen_in"](flow(*a, **k), own)
assert seen(ME, "9.9.9.9") == seen("192.168.50.20", ME, 1, 0) == (v["SELF"],)
assert seen("192.168.50.20", "9.9.9.9") == ("192.168.50.20",)
assert seen("192.168.50.20", "10.1.1.5") == ("192.168.50.20", "10.1.1.5")
assert seen("192.168.50.20", "9.9.9.9", 3, 0) == (), "a stray packet is not a view of the network"
for nobody in ("224.0.0.251", "192.168.50.255", "255.255.255.255", "169.254.1.1", "0.0.0.0", "ff02::fb", "x", ""):
    assert seen("192.168.50.20", nobody) == (), nobody
assert v["seen_in"](flow("192.168.50.20", "9.9.9.9"), frozenset()) == (), "without own addresses nothing is counted"
for broken in ({}, {"flow": 1}, {"flow": {}, "src_ip": 1, "dest_ip": "x"}):
    assert v["seen_in"](broken, own) == ()
class Reply:
    stdout = json.dumps([{"addr_info": [{"local": ME}, {"local": "fe80::1"}]}, {}])
assert v["own_addresses"](lambda *a, **k: Reply) == {ME, "fe80::1"}
def missing(*a, **k):
    raise FileNotFoundError
assert v["own_addresses"](missing) == frozenset()

def fill(root, events):
    (root / "events").mkdir(exist_ok=True)
    with (root / "eve.json").open("a") as stream:
        stream.writelines(json.dumps(e) + "\n" for e in events)
    collector["collect"](root / "eve.json", str(root / "events/events.sqlite"), own=own)

t_sk, t_en = (lambda en, sk: sk), (lambda en, sk: en)
escape = lambda value: html.escape(str(value), True)
home = ["192.168.50.%d" % i for i in range(10, 20)]
with tempfile.TemporaryDirectory() as d:
    root = Path(d)
    assert v["read"](root)["level"] == "measuring"
    fill(root, [flow(ME, "9.9.9.9", age=60)])
    assert v["read"](root, home)["level"] == "measuring", "one minute proves nothing"
    fill(root, [flow(ME, "9.9.9.9", age=3600), flow(home[0], "9.9.9.9")])
    assert v["read"](root, home) ["level"] == "own" and v["read"](root, home)["seen"] == 1
    fill(root, [flow(ip, "9.9.9.9") for ip in home[:4]])
    assert {k: v["read"](root, home)[k] for k in ("level", "seen", "total")} == {"level": "part", "seen": 4, "total": 10}
    assert {k: v["read"](root)[k] for k in ("level", "seen", "total")} == {"level": "part", "seen": 4, "total": 0}
    fill(root, [flow(ip, "9.9.9.9") for ip in home[:5]])
    assert v["read"](root, home)["level"] == "wide"
    assert v["read"](root, home, now + 2 * 86400)["level"] == "measuring", "old observations expire"
    (root / "status").mkdir()
    (root / "status/interface-selection").write_text("eth1")
    assert v["read"](root, home)["level"] == "measuring", "another card starts again"
    db = sqlite3.connect(root / "events/events.sqlite")
    v["save"](db, {"10.0.%d.%d" % (i // 250, i % 250): (now, now + i) for i in range(v["MAX_ADDRESSES"] + 50)})
    assert db.execute("SELECT count(*) FROM visibility").fetchone()[0] <= v["MAX_ADDRESSES"] + 1
    assert db.execute("SELECT count(*) FROM visibility WHERE address='self'").fetchone()[0] == 1
    db.close()
# Questions for names: who asks this computer, and who does not.
def question(source, destination=ME, kind="query", age=60):
    return {**flow(source, destination, age=age), "event_type": "dns", "flow": None, "dns": {"type": kind, "rrname": "private.example"}}

asked = lambda *a, **k: v["asked_by"](question(*a, **k), own)
assert asked("192.168.50.20") == asked("192.168.50.20", kind="request") == "192.168.50.20"
assert asked("192.168.50.20", "9.9.9.9") is asked(ME, "127.0.0.1") is asked("192.168.50.20", kind="answer") is asked("9.9.9.9") is None
assert v["asked_by"]({}, own) is v["asked_by"]({"dns": {"type": "query"}, "src_ip": 4}, own) is None
with tempfile.TemporaryDirectory() as d:
    root = Path(d)
    gateway = "192.168.50.1"
    state = lambda: v["read"](root, home + [gateway], router=gateway)
    fill(root, [flow(ME, "9.9.9.9", age=60)])
    assert state()["names"] == "measuring"
    fill(root, [flow(ME, "9.9.9.9", age=3600)])
    assert state()["names"] == "none"
    fill(root, [question(gateway)])
    assert state()["names"] == "none" and state()["through_router"]
    assert "pýta sa iba router" in v["render"](t_sk, escape, state())
    fill(root, [question(ip) for ip in home[:6]])
    now_seen = state()
    assert (now_seen["names"], now_seen["asking"], now_seen["askable"], now_seen["through_router"]) == ("some", 6, 10, False)
    assert now_seen["silent"] == home[6:] and now_seen["level"] == "own", "asking for names is not a view of connections"
    shown = v["render"](t_sk, escape, now_seen, {home[6]: "<b>Lampa"}, True)
    assert "videné: 6 z 10" in shown and "&lt;b&gt;Lampa (" + home[6] + ")" in shown and "Ako vidieť názvy" not in shown
    assert b"private.example" not in b"".join(p.read_bytes() for p in (root / "events").iterdir()), "the database does not keep the names"

base = {"seen": 4, "asking": 2, "silent": home[:3], "through_router": False}
for level in ("measuring", "own", "part", "wide"):
    for total in (0, 10):
        for names in ("measuring", "none", "some"):
            data = dict(base, level=level, total=total, askable=total, names=names)
            slovak, english = (v["render"](t, escape, data) for t in (t_sk, t_en))
            assert slovak.count("<") == english.count("<") and slovak != english
            assert all(len(re.findall("<" + x + "[ >]", slovak)) == slovak.count("</" + x + ">") for x in ("details", "ol", "li", "div", "section", "p", "span"))

with tempfile.TemporaryDirectory() as d:
    root = Path(d)
    net = root / "net"
    for name, carrier, wireless in (("eth0", "1", False), ("wlan0", "0", True)):
        (net / name).mkdir(parents=True)
        (net / name / "carrier").write_text(carrier + "\n")
        if wireless:
            (net / name / "wireless").mkdir()
    found = guide["cards"](["eth0", "wlan0", "gone"], net, "eth0")
    assert found == [("eth0", True, False, True), ("wlan0", False, True, False), ("gone", None, False, False)]
    off, on = {"live_capture": False}, {"live_capture": True}
    assert guide["steps"](root, found, "auto", False, off) == (False, False, False)
    (root / "rules").mkdir()
    (root / "rules/suricata.rules").write_text("x")
    assert guide["steps"](root, found, "eth0", True, off) == (True, False, False)
    (root / "last_selftest").write_text("x")
    assert guide["steps"](root, found, "eth0", True, on) == (True, True, True)
    first = guide["render"](t_sk, escape, (False, False, False), found, "auto", False, "disabled", "tok")
    assert 'value="eth0" selected' in first and "Wi-Fi, nevhodná" in first and "Živé monitorovanie" in first and "0/3" in first
    assert "<form" not in guide["render"](t_sk, escape, (False, True, False), found, "auto", False, "disabled")
    assert "Skontroluj kábel" in guide["render"](t_sk, escape, (True, True, False), found, "eth0", True, "no_carrier")
    # The option has to be called the same as in Home Assistant.
    for language, word in (("sk", "Živé monitorovanie"), ("en", "Live monitoring")):
        assert 'name: "' + word + '"' in here.with_name("translations").joinpath(language + ".yaml").read_text()
print("HACZE SCUTELIS VISIBILITY TESTS PASSED")
