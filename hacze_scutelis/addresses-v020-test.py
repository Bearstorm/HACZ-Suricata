"""An address that moves to another device must not take the past, the name or the hiding with it."""
import json
import runpy
import sqlite3
import tempfile
from datetime import datetime, timezone
from pathlib import Path

here = Path(__file__)
load = lambda name: runpy.run_path(str(here.with_name(name)))
a, view, names, scanner, notify = (load(n) for n in ("addresses-v020.py", "alert-view-v017.py", "device-names-v017.py", "scanner-v018.py", "notify-v020.py"))
overview = load("alert-history-v014.py")["overview"]
PHONE, METER, OWN = "00:00:5e:00:53:01", "00:00:5e:00:53:02", "00:00:5e:00:53:0a"
OLD, NEW, SERVER = "192.168.50.27", "192.168.50.11", "192.168.50.2"
NOW = 1_800_000_000
text = lambda en, sk: sk
esc = lambda v: str(v).replace("<", "&lt;")

with tempfile.TemporaryDirectory() as d:
    root = Path(d)
    clock = [NOW - 40000]
    watch = a["Observer"](lambda: clock[0])
    assert a["History"](root).who(OLD, NOW) is None, "without a history everything works by address as before"
    names["save"](root, OLD, "Telefón")
    view["change_hidden"](root, "hide", 5, OLD)

    def see(found, at):
        clock[0] = at
        changed = watch.observe(root, found, SERVER)
        for ip, mac, first in changed:
            if first:
                names["bind"](root, ip, mac)
                view["bind_hidden"](root, ip, mac)
        return changed

    assert len(see({OLD: PHONE, SERVER: OWN}, NOW - 40000)) == 2
    assert names["read"](root) == {} and names["read_devices"](root) == {PHONE: "Telefón"}
    assert {(r["sid"], r["source"]) for r in view["read_hidden"](root)} == {(5, OLD), (5, PHONE)}
    assert see({OLD: PHONE, SERVER: OWN}, NOW - 20015) == []
    # A new router: the phone moves and a meter gets its old address.
    assert see({OLD: METER, NEW: PHONE, SERVER: OWN}, NOW - 20000) == [(OLD, METER, False), (NEW, PHONE, True)]
    book = a["History"](root)
    assert book.who(OLD, NOW - 90000) == "?" and book.who(OLD, NOW - 30000) == PHONE
    assert book.who(OLD, NOW - 20015) == PHONE and book.who(OLD, NOW - 20005) == METER == book.who(OLD, NOW)
    assert book.who(NEW, NOW - 20030) == PHONE and book.who(NEW, NOW - 21000) == "?"
    assert book.who(SERVER, 5) == OWN and book.current(OLD) == METER and book.who("192.168.99.9", NOW) is None

    # A long pause leaves a gap that belongs to nobody.
    with tempfile.TemporaryDirectory() as other:
        other, two = Path(other), a["Observer"](lambda: clock[0])
        for at, mac in ((1000, PHONE), (9000, METER)):
            clock[0] = at
            two.observe(other, {OLD: mac})
        pause = a["History"](other)
        assert [pause.who(OLD, t) for t in (900, 1000, 5000, 8950, 99999)] == ["?", PHONE, "?", METER, METER]
        for i in range(200):
            clock[0] = 10000 + i * 15
            two.observe(other, {OLD: PHONE if i % 2 else METER})
        assert len(a["load"](other)[OLD]) == a["MAX_SPANS"]
        a["path_of"](other).write_text("[broken")
        assert a["load"](other) == {}

    (root / "events").mkdir()
    db = sqlite3.connect(root / "events/events.sqlite")
    db.execute("CREATE TABLE alerts (event_id TEXT PRIMARY KEY,timestamp TEXT,severity INTEGER,signature TEXT,signature_id INTEGER,source_ip TEXT,destination_ip TEXT)")
    # Not stored in order of time, as after a restart.
    rows = [(NOW - 80000, 8, OLD), (NOW - 30000, 8, OLD), (NOW - 29000, 8, OLD), (NOW - 10000, 8, OLD), (NOW - 5000, 8, NEW),
            (NOW - 30000, 5, OLD), (NOW - 9000, 5, OLD), (NOW - 8000, 5, NEW)]
    for i, (at, sid, ip) in enumerate(rows):
        db.execute("INSERT INTO alerts VALUES (?,?,1,'ET TEST Example',?,?,?)", (str(i), datetime.fromtimestamp(at, timezone.utc).isoformat(), sid, ip, SERVER))
    db.commit()
    now = datetime.fromtimestamp(NOW, timezone.utc)
    current = lambda ips: {ip: n for ip, n in {OLD: "Merač", NEW: "Telefón", SERVER: "Home Assistant"}.items() if ip in ips}
    people = lambda: {PHONE: "Telefón", METER: "Merač", OWN: "Home Assistant"}
    query = lambda *x, **k: view["query"](root, *x, now=now, resolve=current, people=people, **k)
    shown = {(g["sid"], g["source"], g["labels"][0]): g["count"] for g in query("high")["groups"]}
    assert shown == {(8, OLD, None): 1, (8, OLD, "Telefón"): 2, (8, OLD, "Merač"): 1, (8, NEW, "Telefón"): 1, (5, OLD, "Merač"): 1}, shown
    # The hiding followed the phone; the meter at the same address is still reported.
    assert {(g["source"], g["labels"][0]) for g in query("hidden")["groups"]} == {(OLD, "Telefón"), (NEW, "Telefón")}
    assert query("high")["counts"]["high"] == 6 and query("hidden")["counts"]["hidden"] == 2
    # Searching a device finds it at every address it had, searching an address finds the address.
    assert {g["source"] for g in query("high", PHONE)["groups"]} == {OLD, NEW}
    assert sum(g["count"] for g in query("high", "telefón")["groups"]) == 3
    assert sum(g["count"] for g in query("high", OLD)["groups"]) == 5

    class Then(datetime):
        @classmethod
        def now(cls, tz=None):
            return now
    view["query"].__globals__["datetime"] = Then
    page = view["render"](text, esc, str, root, ("high", "", "24h"), "t", resolve=current, people=people, nameable=names["local_ip"])
    assert "Nevedno, ktoré zariadenie malo vtedy túto adresu: " + OLD in page and "Skryť staré záznamy tejto adresy" in page
    assert 'value="8|' + PHONE + '"' in page and 'value="8|' + OLD + '"' in page and 'name="ip" value="' + PHONE + '"' in page
    assert page.count('<span class="level">● Vysoká</span>') == 5
    card = view["render"](text, esc, str, root, ("high", "", "7d", (8, NEW, SERVER)), "t", resolve=current, people=people, nameable=names["local_ip"])
    assert "do=" + PHONE.replace(":", "%3A") in card.split("Zavrieť</a>")[0]

    sources = dict(overview(root, now, who=a["History"](root).who)["sources"])
    assert sources[(OLD, PHONE)] == 3 and sources[(OLD, METER)] == 2 and sources[(OLD, "?")] == 1

    # Notifications: right name, no repeat after the move, and hiding one device does not silence the other.
    said = []
    notify["enable"](root, True, "sk")
    def add(at, sid, ip):
        n = db.execute("SELECT count(*) FROM alerts").fetchone()[0]
        db.execute("INSERT INTO alerts VALUES (?,?,1,'ET TEST Example',?,?,?)", (str(n), datetime.fromtimestamp(at, timezone.utc).isoformat(), sid, ip, SERVER))
        db.commit()
    check = lambda at: notify["check"](root, lambda m, e: said.append(m), current, now=at, people=people)
    add(NOW - 30000, 8, OLD)
    assert check(NOW) == 1 and "Telefón " + OLD in said[-1]
    add(NOW, 8, NEW)
    assert check(NOW + 5) == 0, "the same phone at its new address"
    add(NOW, 5, NEW)
    assert check(NOW + 10) == 0, "hidden for the phone"
    add(NOW, 5, OLD)
    assert check(NOW + 15) == 1 and "Merač " + OLD in said[-1]
    db.close()

    # Names: the device keeps its name, the old address does not lend it to the next one.
    scanner["store"](root, {"scanned": 1, "devices": {
        PHONE: {"ip": NEW, "online": True, "name": "", "host": "redmi", "last": 9},
        METER: {"ip": OLD, "online": True, "name": "", "host": "", "last": 9},
        "00:00:5e:00:53:03": {"ip": OLD, "online": False, "name": "Lampa", "host": "lamp", "last": 5}}})
    assert scanner["names_by_ip"](root) == {} and scanner["hosts_by_ip"](root) == {NEW: "redmi"}
    assert scanner["names_by_mac"](root) == {PHONE: "redmi", "00:00:5e:00:53:03": "Lampa"}
    holders = lambda r: {ip: s[-1][0] for ip, s in a["History"](r).data.items()}
    found = names["Names"](dns=lambda ip: None, holders=holders).lookup(root, [OLD, NEW])
    assert found == {NEW: "Telefón"}, found
    page = scanner["render"](text, esc, root, typed=names["read_devices"](root), token="t", name_token="n", followed=True)
    assert "Telefón" in page and 'name="ip" value="' + PHONE + '"' in page and "aq=" + PHONE.replace(":", "%3A") in page
    names["save"](root, PHONE, "")
    assert names["read_devices"](root) == {}
print("HACZE SCUTELIS ADDRESS HISTORY TESTS PASSED")
