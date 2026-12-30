"""Scanner: parsing, merging, rendering and one full scan with a fake network."""
import runpy
import tempfile
from pathlib import Path

s = runpy.run_path(str(Path(__file__).with_name("scanner-v018.py")))
names = runpy.run_path(str(Path(__file__).with_name("device-names-v017.py")))
t = lambda en, sk: sk
e = lambda v: __import__("html").escape(str(v if v is not None else "—"), quote=True)

with tempfile.TemporaryDirectory() as d:
    root = Path(d)
    route = root / "route"
    route.write_text("Iface Destination Gateway Flags RefCnt Use Metric Mask\n"
                     "wlan0 00000000 0132A8C0 0003 0 0 600 00000000\n"
                     "eno1 00000000 0132A8C0 0003 0 0 100 00000000\n"
                     "eno1 0032A8C0 00000000 0001 0 0 100 00FFFFFF\n")
    assert s["default_route"](route) == ("eno1", "192.168.50.1")
    assert s["default_route"](root / "missing") == (None, None)

    arp = root / "arp"
    arp.write_text("IP address HW type Flags HW address Mask Device\n"
                   "192.168.50.50 0x1 0x2 00:00:5E:00:53:01 * eno1\n"
                   "192.168.50.72 0x1 0x0 00:00:00:00:00:00 * eno1\n"
                   "172.30.32.2 0x1 0x2 02:42:ac:1e:20:02 * hassio\n"
                   "192.168.50.1 0x1 0x2 aa:bb:cc:00:00:01 * eno1\n"
                   "8.8.8.8 0x1 0x2 aa:bb:cc:00:00:02 * eno1\n")
    assert s["neighbours"]("eno1", "192.168.50.0/24", arp) == {
        "192.168.50.50": "00:00:5e:00:53:01", "192.168.50.1": "aa:bb:cc:00:00:01"}

    oui = root / "oui.csv"
    oui.write_text("Registry,Assignment,Organization Name,Organization Address\n"
                   'MA-L,00005E,Example Networks Inc.,"Irvine, US"\n'
                   "MA-L,70B3D5,IEEE Registration Authority,x\n")
    small = root / "oui36.csv"
    small.write_text("Registry,Assignment,Organization Name,Organization Address\nMA-S,70B3D5123,Small Maker,x\n")
    assert s["vendors"](["00:00:5e:00:53:01", "70:b3:d5:12:34:56"], (oui, small, root / "none")) == {
        "00:00:5e:00:53:01": "Example Networks Inc.", "70:b3:d5:12:34:56": "Small Maker"}
    assert s["random_mac"]("da:00:00:00:00:01") and not s["random_mac"]("00:00:5e:00:53:01")

    records = [
        {"name": "Omada port", "maker": "Example", "macs": ["00-00-5E-00-53-01"], "domains": ["device_tracker"]},
        {"name": "Kamera na verande", "maker": "Example", "model": "CAM-1", "area": "Záhrada",
         "macs": ["00:00:5e:00:53:01"], "domains": ["binary_sensor", "camera"]},
        {"name": "Tlačidlo <b>", "macs": [], "url": "http://192.168.50.35", "domains": ["sensor"]},
        {"name": "Cloud", "macs": [], "url": "https://home.example.com/x", "domains": []},
    ]
    by_mac, by_ip = s["home_assistant"](records)
    assert by_mac["00:00:5e:00:53:01"]["name"] == "Kamera na verande" and by_mac["00:00:5e:00:53:01"]["kind"] == "camera"
    assert list(by_ip) == ["192.168.50.35"]
    assert s["home_assistant"](None) == ({}, {})

    tables = [
        {"192.168.50.50": "00:00:5e:00:53:01", "192.168.50.1": "aa:bb:cc:00:00:01", "192.168.50.35": "00:00:5e:00:53:02"},
        {"192.168.50.50": "00:00:5e:00:53:01", "192.168.50.99": "da:00:00:00:00:99"},
    ]
    clock = [1000]
    network = {"interface": "eno1", "gateway": "192.168.50.1", "address": "192.168.50.10", "mac": "11:22:33:44:55:66", "network": "192.168.50.0/24"}
    swept = []
    scanner = s["Scanner"](lambda: records, network=lambda: network, probe=swept.append,
                           table=lambda i, n: dict(tables.pop(0)), makers=lambda macs: {}, clock=lambda: clock[0])
    page = s["render"](t, e, root, token="tok")
    assert "Zatiaľ sa neskenovalo" in page and 'name="scan_token" value="tok"' in page
    assert "scan_token" not in s["render"](t, e, root)
    assert scanner.scan(root) == "ok" and swept == ["192.168.50.0/24"]
    data = s["load"](root)
    assert len(data["devices"]) == 4 and not any(x["new"] for x in data["devices"].values())
    assert data["devices"]["11:22:33:44:55:66"]["kind"] == "self"
    assert data["devices"]["aa:bb:cc:00:00:01"]["kind"] == "router"
    assert scanner.scan(root) == "busy"
    clock[0] += 60
    assert scanner.scan(root) == "ok"
    data = s["load"](root)
    assert data["devices"]["da:00:00:00:00:99"]["new"] and not data["devices"]["aa:bb:cc:00:00:01"]["online"]
    assert data["devices"]["00:00:5e:00:53:01"]["first"] == 1000

    assert s["names_by_ip"](root)["192.168.50.50"] == "Kamera na verande"
    lookup = names["Names"](dns=lambda ip: None, inventory=s["names_by_ip"])
    assert lookup.lookup(root, ["192.168.50.50", "192.168.50.10"]) == {"192.168.50.50": "Kamera na verande", "192.168.50.10": "Home Assistant"}
    names["save"](root, "192.168.50.50", "Moja kamera")
    assert lookup.lookup(root, ["192.168.50.50"]) == {"192.168.50.50": "Moja kamera"}

    typed = names["read"](root)
    page = s["render"](t, e, root, token="tok", typed=typed, name_token="nt")
    assert "Moja kamera" in page and "Neznáme zariadenie" in page and "Súkromná (náhodná) adresa" in page
    assert 'name="back" value="devices"' in page and "Tlačidlo <b>" not in page
    assert "Neodpovedajú (" in page and "Nové (1)" in page
    assert "192.168.50.99" not in s["render"](t, e, root, ("all", "kamera"), typed=typed)
    assert "Kamera" in s["render"](t, e, root, ("all", "záhrada"), typed=typed)
    assert "/names" not in s["render"](t, e, root, typed=typed)
    for bad in ({"dv": ["x"]}, {"dv": ["all", "new"]}, {"zz": ["1"]}, {"dq": ["a" * 101]}):
        try:
            s["parse_params"](bad)
        except ValueError:
            pass
        else:
            raise AssertionError(bad)

    def fail():
        raise OSError("no network")
    broken = s["Scanner"](lambda: records, network=fail, clock=lambda: clock[0] + 100)
    assert broken.scan(root) == "failed" and len(s["load"](root)["devices"]) == 5
    quiet = s["Scanner"](lambda: 1 / 0, network=lambda: network, probe=lambda n: None,
                         table=lambda i, n: {"192.168.50.50": "00:00:5e:00:53:01"}, makers=lambda m: {}, clock=lambda: clock[0] + 200)
    assert quiet.scan(root) == "ok" and s["load"](root)["home"] is False

with tempfile.TemporaryDirectory() as d:
    gate = __import__("threading").Event()
    background = s["Scanner"](lambda: [], network=lambda: {"interface": "eno1", "network": "192.168.50.0/24"},
                              probe=lambda n: gate.wait(5), table=lambda i, n: {}, makers=lambda m: {})
    assert background.start(d) == "started" and background.running() and background.start(d) == "busy"
    assert "Skenujem" in s["render"](t, e, d, token="tok", running=True)
    gate.set()
    background.thread.join(5)
    assert background.last == "ok" and not background.running() and background.start(d) == "busy"

records = [
    {"name": "Samsung Washer", "maker": "Samsung", "model": "WM-TEST", "macs": ["aa:00:00:00:00:01"], "domains": ["switch"]},
    {"name": "Práčka", "maker": "Miele", "model": "W1", "macs": ["aa:00:00:00:00:02"], "domains": ["switch"]},
    {"name": "Vysávač", "maker": "Dreametech", "macs": ["aa:00:00:00:00:03"], "domains": ["camera", "vacuum"]},
    {"name": "Kamera pri dverách", "maker": "manufacturer", "model": "model", "macs": ["aa:00:00:00:00:04"], "domains": ["camera"]},
    {"name": "Chladnička", "maker": "Example", "model": "P110", "macs": ["aa:00:00:00:00:05"], "domains": ["switch"]},
]
by_mac = s["home_assistant"](records)[0]
assert [by_mac["aa:00:00:00:00:0%d" % i]["kind"] for i in range(1, 6)] == ["appliance", "appliance", "vacuum", "camera", "switch"]
assert by_mac["aa:00:00:00:00:04"]["maker"] == "" and by_mac["aa:00:00:00:00:04"]["model"] == ""
assert s["guess"]("Hangzhou Hikvision Digital Technology Co.,Ltd.")[1] == "Pravdepodobne kamera"
assert s["guess"]("Satellite Corp") is None and s["guess"]("Example") is None
for maker, word in (("Reolink Innovation Limited", "kamera"), ("Brother Industries, Ltd.", "tlačiareň"), ("Ajax Systems DMCC", "alarm"),
                    ("Synology Incorporated", "NAS"), ("Raspberry Pi Trading Ltd", "Raspberry"), ("Miele & Cie. KG", "spotrebič"),
                    ("Espressif Inc.", "domácnosti")):
    assert word in s["guess"](maker)[1], maker
assert s["appliance"]("Samsung Electronics", "Samsung Refrigerator") and not s["appliance"]("Samsung Electronics", "Galaxy Tab")
assert not s["appliance"]("Example", "Fridge") and s["appliance"]("BSH Hausgeräte", "anything")
with tempfile.TemporaryDirectory() as d:
    s["store"](d, {"scanned": 1, "devices": {"aa:00:00:00:00:09": {"ip": "192.168.50.64", "online": True,
               "maker": "Zhejiang Dahua Technology Co., Ltd.", "kind": "", "name": ""}}})
    page = s["render"](t, e, d)
    assert "Pravdepodobne kamera" in page and "odhad podľa výrobcu" in page and "Neznáme (1)" in page

with tempfile.TemporaryDirectory() as d:
    device = lambda ip, maker, name="", kind="": {"ip": ip, "online": True, "maker": maker, "kind": kind, "name": name}
    s["store"](d, {"scanned": 1, "devices": {
        "00:00:5e:00:53:10": device("192.168.50.20", "Shelly", "Named plug"),
        "00:00:5e:00:53:11": device("192.168.50.21", "Reolink Innovation Limited"),
        "00:00:5e:00:53:12": device("192.168.50.22", "Example", "Porch camera", "camera"),
        "00:00:5e:00:53:13": device("192.168.50.23", "Example")}})
    everything = s["render"](t, e, d)
    row = everything.split("Named plug</span>")[1].split("</span>")[0]
    assert "Pravdepodobne" not in row and "Shelly" in row and "odhad podľa výrobcu" in everything
    assert "Kamera (2)" in everything and "Iný prvok inteligentnej domácnosti (1)" in everything and "Neurčený typ (1)" in everything
    cameras = s["render"](t, e, d, ("all", "", "camera"))
    assert "Porch camera" in cameras and "192.168.50.21" in cameras and "Named plug" not in cameras and "Pripojené (2)" in cameras
    found = s["render"](t, e, d, ("all", "porch", ""))
    assert "Pripojené (1)" in found and "Neznáme (0)" in found and "Kamera (1)" in found and "Zrušiť hľadanie" in found
    assert "Neurčený typ (1)" not in found
    assert "dt=camera" in cameras and "Nič nezodpovedá" in s["render"](t, e, d, ("new", "", "camera"))
    assert s["parse_params"]({"dt": ["none"]}) == ("all", "", "none")
    try:
        s["parse_params"]({"dt": ["x"]})
    except ValueError:
        pass
    else:
        raise AssertionError("unknown type accepted")

# automatic scan, newcomers and the message about them
with __import__("tempfile").TemporaryDirectory() as d:
    clock = [1000000]
    table = {"192.168.50.20": "00:00:5e:00:53:20"}
    told = []
    scanner = s["Scanner"](lambda: None, network=lambda: {"network": "192.168.50.0/24", "interface": "x", "address": "192.168.50.2", "gateway": "192.168.50.1", "mac": ""},
                           probe=lambda n: None, table=lambda i, n: dict(table), makers=lambda m: {}, clock=lambda: clock[0],
                           announce=lambda message, events: told.append((message, events)))
    assert s["schedule"](d) == 0 and scanner.tick(d) is False
    s["set_schedule"](d, 1)
    try:
        s["set_schedule"](d, 5)
    except ValueError:
        pass
    else:
        raise AssertionError("bad interval accepted")
    assert scanner.tick(d) is True
    scanner.thread.join(5)
    assert not told, "the first inventory is not news"
    table["192.168.50.21"] = "00:00:5e:00:53:21"
    assert scanner.tick(d) is False
    clock[0] += 3600
    assert scanner.tick(d) is True
    scanner.thread.join(5)
    assert [x["ip"] for x in told[0][1]] == ["192.168.50.21"] and "192.168.50.21" in told[0][0]
    assert s["load"](d)["devices"]["00:00:5e:00:53:21"]["new"]
    clock[0] += 3600
    assert scanner.scan(d) == "ok" and len(told) == 1, "told once"
    assert s["load"](d)["devices"]["00:00:5e:00:53:21"]["new"], "new for a day"
    clock[0] += 86400
    scanner.scan(d)
    assert not s["load"](d)["devices"]["00:00:5e:00:53:21"]["new"]
    hostile = {"fresh": ["00:00:5e:00:53:30"], "devices": {"00:00:5e:00:53:30": {"ip": "192.168.50.30", "name": "[click](http://x)"}}}
    assert "](" not in s["notice"](hostile)[0]

# the page says when the next automatic scan comes
with __import__("tempfile").TemporaryDirectory() as d:
    from datetime import datetime as when
    clock = int(__import__("time").time())
    s["store"](d, {"scanned": clock, "devices": {}})
    s["set_schedule"](d, 1)
    page = s["render"](lambda en, sk: sk, str, d, token="t")
    assert "Ďalšie bude o " + when.fromtimestamp(clock + 3600).strftime("%H:%M") in page
    s["set_schedule"](d, 0)
    assert "Ďalšie bude" not in s["render"](lambda en, sk: sk, str, d, token="t")

# confirmed devices and the port check
with __import__("tempfile").TemporaryDirectory() as d:
    mac = "00:00:5e:00:53:40"
    s["store"](d, {"scanned": 1, "devices": {mac: {"ip": "192.168.50.40", "online": True, "maker": "", "kind": "", "name": ""}}})
    render = lambda *a: s["render"](lambda en, sk: sk, str, d, *a, token="t")
    assert "Neznáme (1)" in render() and "Poznám toto zariadenie" in render()
    s["set_trusted"](d, mac, True)
    assert "Neznáme (0)" in render() and "Predsa ho nepoznám" in render()
    s["set_trusted"](d, mac, False)
    assert "Neznáme (1)" in render()
    # Opened from a notification: one card with the decision, whichever filter is on.
    opened = s["parse_params"]({"do": [mac]})
    assert opened == ("all", "", "", "", mac)
    page = render(opened)
    assert "Poznáš toto zariadenie?" in page and page.index('class="result"') < page.index('class="alert device"')
    assert "už nie je v zozname" in render(("all", "", "", "", "00:00:5e:00:53:98"))
    assert "Podozrivé (" not in page
    s["decide"](d, mac, "suspect")
    page = render(opened)
    assert "Podozrivé (1)" in page and "SCUTELIS ho neodpojí" in page and "Zrušiť podozrenie" in page
    s["decide"](d, mac, "know")
    assert s["trusted"](d) == {mac} and s["suspects"](d) == set()
    assert "Označené ako zariadenie, ktoré poznáš" in render(opened)
    s["decide"](d, mac, "forget")
    assert s["trusted"](d) == set() == s["suspects"](d)
    for call in (lambda: s["decide"](d, mac, "trust"), lambda: s["parse_params"]({"do": ["x"]})):
        try:
            call()
        except ValueError:
            pass
        else:
            raise AssertionError("accepted an unknown decision or address")
    data = {"fresh": [mac], "devices": s["load"](d)["devices"]}
    message, events = s["notice"](data, "sk", lambda place: "/app/x" + place)
    assert "[**neznáme**](/app/x/device/00-00-5e-00-53-40)" in message and events[0]["url"].endswith("53-40")
    assert "](" not in s["notice"](data, "sk")[0] and "url" not in s["notice"](data, "sk", lambda place: None)[1][0]
    asked = []
    # Names from the network: useful as a title, but the device chose them, so it stays undecided.
    for bad, good in (("xboxone", "xboxone"), ("tv.home.arpa", "tv"), ("unknown", ""), ("00005e005340", ""), ("192-168-50-40", ""), (None, ""), ("a\nb", "ab")):
        assert s["host_name"](bad) == good, (bad, s["host_name"](bad))
    net = {"network": "192.168.50.0/24", "address": "192.168.50.2", "gateway": "192.168.50.1"}
    first = s["merge"]({"scanned": 1, "devices": {}}, {"192.168.50.41": "00:00:5e:00:53:41"}, ({}, {}), net, 5, lambda macs: {}, {"00:00:5e:00:53:41": "xboxone"})
    assert s["merge"](__import__("copy").deepcopy(first), {"192.168.50.41": "00:00:5e:00:53:41"}, ({}, {}), net, 6, lambda macs: {})["devices"]["00:00:5e:00:53:41"]["host"] == "xboxone"
    with __import__("tempfile").TemporaryDirectory() as h:
        s["store"](h, first)
        page = s["render"](lambda en, sk: sk, str, h, token="t")
        assert "xboxone" in page and "Názov, ktorý zariadenie hlási v sieti" in page and "Neznáme (1)" in page
        assert s["hosts_by_ip"](h) == {"192.168.50.41": "xboxone"} and s["names_by_ip"](h) == {}
    # One notification grows; a dismissed one starts again; a decision takes the device out of it.
    with __import__("tempfile").TemporaryDirectory() as h:
        macs = ["00:00:5e:00:53:%02x" % i for i in range(1, 5)]
        said, state, seen = [], {"shown": False, "gone": 0}, {}
        def dismiss():
            state["gone"] += 1
        def tell(message, events):
            said.append((message, [x["mac"] for x in events]))
            state["shown"] = True
        clock = [100000]
        box = s["Scanner"](lambda: [{"name": "Lampa", "macs": [macs[2]], "domains": ["light"]}], network=lambda: dict(net, interface="x"),
                           probe=lambda n: None, table=lambda i, n: dict(seen), makers=lambda m: {}, clock=lambda: clock[0], announce=tell,
                           link=lambda place: "/app/x" + place, hosts=lambda found: {macs[1]: "xboxone"}, shown=lambda: state["shown"], dismiss=dismiss)
        def scan(*which):
            seen.update({"192.168.50.%d" % (10 + i): macs[i] for i in which})
            clock[0] += 3600
            assert box.scan(h) == "ok"
        s["set_schedule"](h, 1, "sk")
        scan(0)
        assert not said, "the first scan never notifies"
        scan(1)
        scan(2)
        message, events = said[-1]
        assert "xboxone" in message and "Lampa" in message and message.index("Lampa") < message.index("xboxone") and events == [macs[2]]
        assert message.count("už je v Home Assistante") == 1 and "už je v Home Assistante" in message.split("Lampa")[1].split("\n")[0]
        s["decide"](h, macs[1], "know")
        box.settle(h)
        assert "xboxone" not in said[-1][0] and "Lampa" in said[-1][0] and said[-1][1] == []
        s["decide"](h, macs[2], "suspect")
        box.settle(h)
        assert state["gone"] == 1
        s["decide"](h, macs[2], "forget")
        state["shown"], before = False, len(said)
        box.settle(h)
        assert len(said) == before, "a dismissed notification does not come back"
        scan(3)
        assert "Lampa" not in said[-1][0] and said[-1][1] == [macs[3]]
    assert s["probe"](d, mac, check=lambda ip, port: asked.append(ip) or port in (23, 9100)) == [23, 9100]
    assert set(asked) == {"192.168.50.40"}
    page = render(("all", "", "", mac))
    assert "Preverenie dokončené" in page and "Zavrieť výsledok" in page and page.count("Poznám toto zariadenie") == 2
    assert "Uložené o " in s["render"](lambda en, sk: sk, str, d, token="t", saved=True)
    assert "Pravdepodobne tlačiareň" in page and "podľa portov" in page and "Telnet posiela" in page
    assert s["parse_params"]({"dp": [mac]}) == ("all", "", "", mac)
    for bad in ("00:00:5e:00:53:99", "192.168.50.1"):
        for call in (lambda: s["probe"](d, bad, check=lambda *a: True), lambda: s["set_trusted"](d, bad, True)):
            try:
                call()
            except ValueError:
                pass
            else:
                raise AssertionError("accepted a device that is not in the list")
    assert s["port_hint"]([5000, 5001])[2] == "nas" and s["port_hint"]([80]) is None

print("HACZE SCUTELIS SCANNER TESTS PASSED")
