"""Filtered alert list: grouping, filters, hiding and the ingress actions around it."""
import http.client
import json
import re
import runpy
import sqlite3
import tempfile
import threading
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path
from urllib.parse import urlencode

here = Path(__file__)
view = runpy.run_path(str(here.with_name("alert-view-v017.py")))
web = runpy.run_path(str(here.with_name("web-v013.py")))
named = runpy.run_path(str(here.with_name("device-names-v017.py")))
# Tests must not depend on the DNS of the machine running them.
web["names"].dns = lambda ip: None
now = datetime.now(timezone.utc)

def stamp(minutes):
    return (now - timedelta(minutes=minutes)).astimezone(timezone(timedelta(hours=1))).strftime("%Y-%m-%dT%H:%M:%S.%f%z")

def fill(root, rows):
    (root / "events").mkdir(exist_ok=True)
    db = sqlite3.connect(root / "events/events.sqlite")
    db.execute("CREATE TABLE IF NOT EXISTS alerts (event_id TEXT PRIMARY KEY,timestamp TEXT,severity INTEGER,signature TEXT,signature_id INTEGER,source_ip TEXT,destination_ip TEXT)")
    start = db.execute("SELECT count(*) FROM alerts").fetchone()[0]
    db.executemany("INSERT INTO alerts VALUES (?,?,?,?,?,?,?)", [(str(start + i), *row) for i, row in enumerate(rows)])
    db.commit()
    db.close()

with tempfile.TemporaryDirectory() as d:
    root = Path(d)
    assert view["query"](root) is None
    (root / "options.json").write_text(json.dumps({"live_capture": False, "language": "en"}))
    # Oldest first, as the collector inserts them.
    fill(root, [(stamp(60 * 24 * 10), 1, "ET MALWARE <script>old</script>", 1, "192.0.2.9", "192.0.2.1")]
         + [(stamp(300), 3, "SURICATA UDPv4 invalid checksum", 2, "192.0.2.3", "192.0.2.1")] * 5
         + [(stamp(20), 1, "ET INFO Http Client Body contains passwd= in cleartext", 3, "192.0.2.4", "192.0.2.8")] * 3
         + [(stamp(10), 2, "ET SCAN example", 4, "192.0.2.5", "192.0.2.1")] * 2)

    data = view["query"](root)
    assert [g["sid"] for g in data["groups"]] == [4, 3]
    assert [g["count"] for g in data["groups"]] == [2, 3]
    assert data["counts"] == {"important": 5, "high": 3, "low": 0, "technical": 5, "all": 10, "hidden": 0}
    assert view["query"](root, period="1h")["counts"]["all"] == 5
    assert view["query"](root, period="7d")["counts"]["all"] == 10
    assert view["query"](root, period="all")["counts"]["all"] == 11
    assert view["query"](root, "all", "192.0.2.3")["counts"]["all"] == 5
    assert [g["sid"] for g in view["query"](root, "all", "without encryption")["groups"]] == [3]
    limited = view["query"](root, "all", period="all", window=4)
    assert limited["truncated"] and limited["counts"]["all"] == 4
    assert view["explain"]("unknown rule") is None

    # Questions for everyday endings are information; hostile ones and anything of high severity stay important.
    for signature, before, after in (("ET DNS Query for .cc TLD", 2, 3), ("ET DNS Query for .to TLD", 2, 3), ("ET INFO Observed DNS Query to .biz TLD", 2, 3),
                                     ("ET DNS Query to a *.top domain - Likely Hostile", 2, 2), ("ET DYN_DNS DYNAMIC_DNS Query to a Suspicious no-ip Domain", 2, 2),
                                     ("ET DNS Query for .cc TLD", 1, 1), ("ET MALWARE x .cc TLD", 2, 2), ("ET INFO OpenAI API Domain in DNS Lookup (api .openai .com)", 2, 2)):
        assert view["level_of"](before, signature) == after, signature
        assert signature.startswith("ET MALWARE") or all(view["explain"](signature)[0]), signature
    assert view["explain"]("ET DNS Query for .cc TLD")[0][1].endswith(".cc") and view["explain"]("ET DNS Query for .to TLD")[0][1].endswith(".to")
    with tempfile.TemporaryDirectory() as calm:
        fill(Path(calm), [(stamp(5), 2, "ET DNS Query for .cc TLD", 21, "192.0.2.4", "192.0.2.8")] * 3 + [(stamp(4), 2, "ET DNS Query to a *.top domain - Likely Hostile", 22, "192.0.2.4", "192.0.2.8")])
        data = view["query"](Path(calm))
        assert data["counts"] == {"important": 1, "high": 0, "low": 3, "technical": 0, "all": 4, "hidden": 0} and [g["sid"] for g in data["groups"]] == [22]
        assert view["query"](Path(calm), "low")["groups"][0]["severity"] == 3
    view["change_hidden"](root, "hide", 2, None)
    view["change_hidden"](root, "hide", 3, "192.0.2.4")
    data = view["query"](root, "hidden")
    assert data["counts"] == {"important": 2, "high": 0, "low": 0, "technical": 0, "all": 2, "hidden": 8}
    assert {g["scope"] for g in data["groups"]} == {"all", "device"}
    view["change_hidden"](root, "show", 2, None)
    view["change_hidden"](root, "show", 3, "192.0.2.4")
    assert view["read_hidden"](root) == []
    for bad in (("hide", -1, None), ("hide", 1, "x" * 65), ("delete", 1, None)):
        try:
            view["change_hidden"](root, *bad)
            raise AssertionError(bad)
        except ValueError:
            pass

    # A DNS server at home repeats a lookup under its own address: one alert of the device that asked.
    with tempfile.TemporaryDirectory() as other_dir:
        dns, rule = Path(other_dir), "ET TEST Suspicious DNS Lookup"
        def at(seconds):
            return (now - timedelta(seconds=seconds)).strftime("%Y-%m-%dT%H:%M:%S.%f%z")
        phone, server_ip, far = "192.168.50.20", "192.168.50.2", ("9.9.9.9", "1.1.1.1", "1.0.0.1")
        fill(dns, [(at(600), 1, rule, 8, phone, server_ip)] + [(at(599.9), 1, rule, 8, server_ip, x) for x in far]
             + [(at(300), 1, rule, 8, "192.168.50.21", server_ip), (at(299), 1, rule, 8, server_ip, far[0])]
             + [(at(100), 1, rule, 8, server_ip, far[1])]           # its own lookup stays its own alert
             + [(at(50), 1, "ET MALWARE x", 9, phone, server_ip), (at(49.9), 1, "ET MALWARE x", 9, server_ip, far[0])])
        data = view["query"](dns, "high")
        found = {(g["sid"], g["source"], g["destination"]): (g["count"], sorted(g["onward"])) for g in data["groups"]}
        assert found == {(8, phone, server_ip): (4, sorted(far)), (8, "192.168.50.21", server_ip): (2, [far[0]]),
                         (8, server_ip, far[1]): (1, []), (9, phone, server_ip): (1, []), (9, server_ip, far[0]): (1, [])}, found
        assert data["counts"]["high"] == 9, "no record is lost"
        assert [g["source"] for g in view["query"](dns, "high", "1.0.0.1")["groups"]] == [phone]
        view["change_hidden"](dns, "hide", 8, phone)
        assert view["query"](dns, "high")["counts"] == {"important": 5, "high": 5, "low": 0, "technical": 0, "all": 5, "hidden": 4}
        chain = [(1, at(9), 8, phone, server_ip), (2, at(8.9), 8, server_ip, "192.168.50.1"), (3, at(8.8), 8, "192.168.50.1", far[0])]
        assert {k: v[0] for k, v in view["forwarded"](chain).items()} == {2: 1, 3: 1}

    web["page"].__globals__["ROOT"] = root

    class TestHandler(web["Handler"]):
        ips_trusted_supervisor = True
        def setup(self):
            super().setup()
            self.client_address = ("172.30.32.2", self.client_address[1])

    admin = {"X-Remote-User-Id": "a" * 32, "X-Remote-User-Groups": "system-admin"}
    server = web["HTTPServer"](("127.0.0.1", 0), TestHandler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()

    def request(path="/", fields=None, identity=admin):
        connection = http.client.HTTPConnection("127.0.0.1", server.server_port, timeout=10)
        headers = dict(identity)
        body = None
        if fields is not None:
            body = urlencode(fields, doseq=True)
            headers["Content-Type"] = "application/x-www-form-urlencoded"
        connection.request("GET" if fields is None else "POST", path, body, headers)
        response = connection.getresponse()
        result = response.status, response.read().decode(), response.getheader("Location")
        connection.close()
        return result

    try:
        code, page, _ = request("/?av=all&ap=all")
        assert code == 200 and "<script>old" not in page and page.count("<script>") == 1 and "&lt;script&gt;old" in page
        assert "Password sent without encryption" in page and 'id="alert-form"' in page
        contact = page[page.index('id="contact-card"'):page.index("info@scutelis.com")]
        released = re.search(r'version: "([0-9.]+)"', here.with_name("config.yaml").read_text())
        assert "Version</small>" + web["VERSION"] + "</p>" in contact and (not released or released.group(1) == web["VERSION"])
        token = re.search(r'name="alert_token" value="([a-f0-9]{64})"', page).group(1)
        other = request("/?av=all", identity={**admin, "X-Remote-User-Groups": "system-users"})[1]
        assert "alert_token" not in other and 'name="hide"' not in other
        for bad in ("/?av=nope", "/?ap=2y", "/?av=all&verdict=all", "/?aq=" + "x" * 101):
            assert request(bad)[0] == 400, bad
        base = {"alert_token": token, "av": "all", "ap": "24h"}
        assert request("/alerts", dict(base, hide="3|192.0.2.4"), identity={})[0] == 403
        assert request("/alerts", dict(base, alert_token="0" * 64, hide="2|"))[0] == 403
        # High severity needs a single device and an explicit confirmation.
        assert request("/alerts", dict(base, hide="3|192.0.2.4"))[0] == 400
        assert request("/alerts", dict(base, hide="3|", confirm=["3|"]))[0] == 400
        assert request("/alerts", dict(base, hide="99|"))[0] == 400
        assert view["read_hidden"](root) == []
        code, _, location = request("/alerts", dict(base, hide="3|192.0.2.4", confirm=["3|192.0.2.4"]))
        assert code == 303 and location == "./?av=all&ap=24h&ok=2#history"
        assert request("/alerts", dict(base, hide="2|"))[0] == 303
        assert len(view["read_hidden"](root)) == 2
        # Opened from a notification: the alert is shown first with its decision; odd addresses are refused.
        opened = request("/?" + urlencode({"av": "all", "ap": "7d", "ao": "4|192.0.2.5|192.0.2.1"}))[1]
        assert opened.index('class="result"') < opened.index('class="alert ')
        assert "no longer in this list" in request("/?" + urlencode({"av": "high", "ao": "3|192.0.2.4|192.0.2.8"}))[1]
        for bad in ("x|192.0.2.4|", "3|<b>|", "3|192.0.2.4", "3|192.0.2.4||"):
            assert request("/?" + urlencode({"ao": bad}))[0] == 400, bad
        # Naming: administrator only, home addresses only, searchable by name.
        naming = dict(base, ip="192.0.2.4", label="x")
        assert request("/names", naming)[0] == 400
        home = dict(base, ip="192.168.50.20", label="  Kamera\n<dvor> ")
        assert request("/names", home, identity={})[0] == 403
        assert request("/names", dict(home, hide="2|"))[0] == 400
        assert request("/names", home)[0] == 303
        assert named["read"](root) == {"192.168.50.20": "Kamera<dvor>"}
        fill(root, [(stamp(1), 1, "ET INFO named device", 7, "192.168.50.20", "192.168.50.8")])
        page = request("/?av=all&aq=kamera")[1]
        assert "Kamera&lt;dvor&gt;" in page and "<dvor>" not in page and "ET INFO named device" in page
        assert 'action="./names"' in page
        assert 'action="./names"' not in request("/?av=all", identity={**admin, "X-Remote-User-Groups": "system-users"})[1]
        assert request("/names", dict(home, label=""))[0] == 303
        assert named["read"](root) == {}
        hidden = request("/?av=hidden")[1]
        assert 'name="show" value="3|192.0.2.4"' in hidden and 'name="show" value="2|"' in hidden
        assert request("/alerts", dict(base, show="2|"))[0] == 303
        assert len(view["read_hidden"](root)) == 1
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=5)

assert named["local_ip"]("192.168.50.5") and not named["local_ip"]("8.8.8.8") and not named["local_ip"]("x")
assert named["from_states"]([{"entity_id": "device_tracker.a", "attributes": {"ip": "192.168.50.5", "friendly_name": "Phone"}},
                             {"entity_id": "sensor.b", "attributes": {"ip": "192.168.50.6", "friendly_name": "Nope"}}]) == {"192.168.50.5": "Phone"}
with tempfile.TemporaryDirectory() as d:
    def slow(ip):
        time.sleep(0.6)
        return "printer"
    resolver = named["Names"](lambda: 1 / 0, slow, budget=0.05)
    started = time.monotonic()
    assert resolver.lookup(Path(d), ["192.168.50.7", "8.8.8.8", None]) == {}
    assert time.monotonic() - started < 0.4
    time.sleep(0.8)
    assert resolver.lookup(Path(d), ["192.168.50.7"]) == {"192.168.50.7": "printer"}
    named["save"](Path(d), "192.168.50.7", "Office printer")
    assert resolver.lookup(Path(d), ["192.168.50.7"]) == {"192.168.50.7": "Office printer"}

with tempfile.TemporaryDirectory() as d:
    root = Path(d)
    fill(root, [(stamp((300000 - i) / 200), 3 if i % 500 else 2, "rule %d" % (i % 40), i % 40,
                 "192.0.2.%d" % (i % 50), "192.0.2.1") for i in range(300000)])
    started = time.monotonic()
    result = view["query"](root)
    elapsed = time.monotonic() - started
    assert result and result["groups"] and result["truncated"]
    print("300k rows, 200k searched: %.2f s" % elapsed)

# A whole IP address selects that device only; a partial one still searches.
with __import__("tempfile").TemporaryDirectory() as d:
    root = __import__("pathlib").Path(d); (root/"events").mkdir()
    db = __import__("sqlite3").connect(root/"events/events.sqlite")
    db.execute("CREATE TABLE alerts (event_id TEXT PRIMARY KEY,timestamp TEXT,severity INTEGER,signature TEXT,signature_id INTEGER,source_ip TEXT,destination_ip TEXT)")
    db.executemany("INSERT INTO alerts VALUES (?,?,?,?,?,?,?)", [(str(i),"2026-12-29T10:00:00.000000+0000",3,"x",1,a,b) for i,(a,b) in enumerate([("192.168.50.7","192.168.50.1"),("192.168.50.10","192.168.50.50"),("192.168.50.70","192.168.50.7")])])
    db.commit(); db.close()
    q = lambda s: runpy.run_path(str(__import__("pathlib").Path(__file__).with_name("alert-view-v017.py")))["query"](root,"all",s,"all")["counts"]["all"]
    assert q("192.168.50.7") == 2 and q("192.168.50.50") == 1 and q("192.168.50.") == 3 and q("192.168.50.9") == 0, (q("192.168.50.7"), q("192.168.50."))

# The detail shows the recorded request and explains common rule families.
with __import__("tempfile").TemporaryDirectory() as d:
    root = Path(d)
    collector = runpy.run_path(str(here.with_name("incremental-collector-v011.py")))
    (root / "events").mkdir()
    log = root / "eve.json"
    log.write_text(json.dumps({"event_type": "alert", "timestamp": stamp(5), "src_ip": "192.0.2.4", "dest_ip": "192.0.2.8",
        "alert": {"severity": 1, "signature": "ET WEB_SERVER HTTP Smuggling Attempt", "signature_id": 9},
        "http": {"hostname": "cam<x>", "http_method": "GET", "url": "/s%0d%0a?pw=secret", "status": 404}}) + "\n")
    collector["collect"](log, str(root / "events/events.sqlite"))
    html_ = view["render"](lambda en, sk: sk, lambda v: __import__("html").escape(str(v), True), str, root)
    assert "Požadovaná adresa" in html_ and "cam&lt;x&gt;/s%0d%0a?" in html_ and "secret" not in html_
    assert "znak nového riadku" in html_ and "môže skrývať ďalšiu" in html_
for text, title in (("ET EXPLOIT x", "security flaw"), ("ET DROP Spamhaus", "blocklist"), ("ET TROJAN x", "malware"), ("GPL ICMP PING", "Ping")):
    assert title in view["explain"](text)[0][0], text

# Names devices asked for: counted per device, never twice for a question passed on, searchable and escaped.
with tempfile.TemporaryDirectory() as d:
    root = Path(d)
    (root / "events").mkdir()
    def lookup(seconds, source, destination, name, severity=2):
        return json.dumps({"event_type": "alert", "timestamp": (now - timedelta(seconds=seconds)).strftime("%Y-%m-%dT%H:%M:%S.%f%z"),
                           "src_ip": source, "dest_ip": destination, "dns": {"query": [{"type": "query", "rrname": name, "rrtype": "A"}]} if name else None,
                           "alert": {"severity": severity, "signature": "ET DNS Query for .cc TLD", "signature_id": 5}}) + "\n"
    (root / "eve.json").write_text(
        lookup(900, "192.168.50.20", "192.168.50.2", "Api.Example.cc") + lookup(899.9, "192.168.50.2", "9.9.9.9", "api.example.cc")
        + lookup(600, "192.168.50.20", "192.168.50.2", "api.example.cc") + lookup(300, "192.168.50.20", "192.168.50.2", "<b>.cc")
        + lookup(200, "192.168.50.21", "192.168.50.2", None))
    collect = runpy.run_path(str(here.with_name("incremental-collector-v011.py")))["collect"]
    for _ in range(2):  # reading again adds nothing
        collect(root / "eve.json", str(root / "events/events.sqlite"))
    groups = {g["source"]: g for g in view["query"](root, "low")["groups"]}
    assert set(groups) == {"192.168.50.20", "192.168.50.21"}
    assert groups["192.168.50.20"]["asked"] == [("api.example.cc", 2), ("<b>.cc", 1)] and groups["192.168.50.20"]["count"] == 4
    assert groups["192.168.50.21"]["asked"] == []
    assert [g["source"] for g in view["query"](root, "all", "API.example")["groups"]] == ["192.168.50.20"]
    escape = lambda v: __import__("html").escape(str(v), True)
    slovak = view["render"](lambda en, sk: sk, escape, str, root, ("low", "", "24h"))
    assert "Hľadané názvy" in slovak and "api.example.cc +1" in slovak and "<b>.cc" not in slovak and "nie je zaznamenaný" in slovak
    english = view["render"](lambda en, sk: en, escape, str, root, ("technical", "", "24h"))
    assert "Names it asked for" not in english and "Remarks of the detection engine" in english

assert view["is_technical"](3, "SURICATA UDPv4 invalid checksum")
assert not view["is_technical"](1, "SURICATA x") and not view["is_technical"](2, "SURICATA x") and not view["is_technical"](3, "ET INFO Suricata x")

print("HACZE_SCUTELIS_ALERT_VIEW_TEST_PASSED")
