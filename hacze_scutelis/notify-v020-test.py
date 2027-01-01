"""New high severity alerts are announced once, in the language of who switched it on."""
import json
import runpy
import sqlite3
import tempfile
from pathlib import Path

here = Path(__file__)
notify = runpy.run_path(str(here.with_name("notify-v020.py")))
view = runpy.run_path(str(here.with_name("alert-view-v017.py")))
dates = runpy.run_path(str(here.with_name("dates-v020.py")))

assert dates["day_time"]("2026-12-29T22:05:00", True) == "29.12.2026 22:05"
assert dates["day_time"]("2026-12-29T22:05:00", False) == "Dec 29, 2026, 10:05 PM"
assert dates["day_time"]("2026-12-29T00:05:00", False, True) == "Dec 29, 12:05 AM"
assert dates["day_time"](None, True) == "—" and dates["day_time"]("never", True) == "never"

def add(root, rows):
    (root / "events").mkdir(exist_ok=True)
    db = sqlite3.connect(root / "events/events.sqlite")
    db.execute("CREATE TABLE IF NOT EXISTS alerts (event_id TEXT PRIMARY KEY,timestamp TEXT,severity INTEGER,signature TEXT,signature_id INTEGER,source_ip TEXT,destination_ip TEXT)")
    start = db.execute("SELECT count(*) FROM alerts").fetchone()[0]
    db.executemany("INSERT INTO alerts VALUES (?,?,?,?,?,?,?)",
                   [(str(start + i), "2026-12-29T22:05:00", severity, text, sid, "192.168.50.4", "192.168.50.8")
                    for i, (severity, text, sid) in enumerate(rows)])
    db.commit()
    db.close()

with tempfile.TemporaryDirectory() as d:
    root = Path(d)
    told = []
    say = lambda message, events: told.append((message, events))
    add(root, [(1, "ET MALWARE old", 1)])
    assert notify["check"](root, say) == 0, "off by default"
    notify["enable"](root, True, "sk")
    assert notify["check"](root, say) == 0 and not told, "older alerts are not news"
    add(root, [(1, "ET MALWARE [x](http://y)", 2)] * 3 + [(3, "noise", 3), (1, "ET EXPLOIT hidden", 4)])
    view["change_hidden"](root, "hide", 4, "192.168.50.4")
    assert notify["check"](root, say, lambda ips: {"192.168.50.4": "Camera"}) == 1
    message, events = told[0]
    assert "Závažný incident" in message and "29.12. 22:05" in message and "Camera 192.168.50.4" in message
    assert "](" not in message and [e["signature_id"] for e in events] == [2]
    add(root, [(1, "ET MALWARE again", 2)])
    assert notify["check"](root, say) == 0, "the same pair once a day"
    add(root, [(1, "ET MALWARE again", 2)])
    assert notify["check"](root, say, now=__import__("time").time() + 90000) == 1
    notify["enable"](root, True, "en")
    add(root, [(1, "ET TROJAN x", 9)])
    notify["check"](root, say)
    assert "High severity alert" in told[-1][0] and "Dec 29, 10:05 PM" in told[-1][0]
    # The name a device asked for is shown as code, never as a link or as markup.
    db = sqlite3.connect(root / "events/events.sqlite")
    db.execute("CREATE TABLE alert_names (alert INTEGER PRIMARY KEY,name TEXT NOT NULL)")
    row = db.execute("INSERT INTO alerts VALUES ('named','2026-12-29T22:05:00',1,'ET TEST DNS Lookup',12,'192.168.50.4','192.168.50.8')").lastrowid
    db.execute("INSERT INTO alert_names VALUES (?,?)", (row, "www.exa`[m](ple.cc"))
    db.commit()
    db.close()
    assert notify["check"](root, say) == 1
    assert "`www.exa  m  ple.cc`" in told[-1][0] and told[-1][1][0]["name"] == "www.exa`[m](ple.cc", told[-1]
    # Links lead to the alert itself, and a lookup passed on by a DNS server is one item.
    def raw(rows):
        db = sqlite3.connect(root / "events/events.sqlite")
        first = db.execute("SELECT count(*) FROM alerts").fetchone()[0]
        db.executemany("INSERT INTO alerts VALUES (?,?,1,'ET TEST DNS Lookup',11,?,?)", [(str(first + i), *r) for i, r in enumerate(rows)])
        db.commit()
        db.close()
    raw([("2026-12-29T22:05:00.100000+0100", "192.168.50.20", "192.168.50.2")])
    assert notify["check"](root, say, link=lambda place: "/app/x" + place) == 1
    message, events = told[-1]
    assert "(/app/x/alert/11/192.168.50.20/192.168.50.2)" in message and events[0]["url"] in message
    raw([("2026-12-29T22:05:00.200000+0100", "192.168.50.2", ip) for ip in ("9.9.9.9", "1.1.1.1")])
    assert notify["check"](root, say) == 0, "passed on after the previous check"
    notify["enable"](root, False, "en")
    add(root, [(1, "ET TROJAN y", 10)])
    assert notify["check"](root, say) == 0

print("HACZE SCUTELIS NOTIFY TESTS PASSED")
