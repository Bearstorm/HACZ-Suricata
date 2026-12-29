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
                     "wlan0 00000000 0101A8C0 0003 0 0 600 00000000\n"
                     "eno1 00000000 0101A8C0 0003 0 0 100 00000000\n"
                     "eno1 0001A8C0 00000000 0001 0 0 100 00FFFFFF\n")
    assert s["default_route"](route) == ("eno1", "192.168.1.1")
    assert s["default_route"](root / "missing") == (None, None)

    arp = root / "arp"
    arp.write_text("IP address HW type Flags HW address Mask Device\n"
                   "192.168.1.71 0x1 0x2 8C:86:DD:02:E2:80 * eno1\n"
                   "192.168.1.72 0x1 0x0 00:00:00:00:00:00 * eno1\n"
                   "172.30.32.2 0x1 0x2 02:42:ac:1e:20:02 * hassio\n"
                   "192.168.1.1 0x1 0x2 aa:bb:cc:00:00:01 * eno1\n"
                   "8.8.8.8 0x1 0x2 aa:bb:cc:00:00:02 * eno1\n")
    assert s["neighbours"]("eno1", "192.168.1.0/24", arp) == {
        "192.168.1.71": "8c:86:dd:02:e2:80", "192.168.1.1": "aa:bb:cc:00:00:01"}

    oui = root / "oui.csv"
    oui.write_text("Registry,Assignment,Organization Name,Organization Address\n"
                   'MA-L,8C86DD,TP-Link Systems Inc.,"Irvine, US"\n'
                   "MA-L,70B3D5,IEEE Registration Authority,x\n")
    small = root / "oui36.csv"
    small.write_text("Registry,Assignment,Organization Name,Organization Address\nMA-S,70B3D5123,Small Maker,x\n")
    assert s["vendors"](["8c:86:dd:02:e2:80", "70:b3:d5:12:34:56"], (oui, small, root / "none")) == {
        "8c:86:dd:02:e2:80": "TP-Link Systems Inc.", "70:b3:d5:12:34:56": "Small Maker"}
    assert s["random_mac"]("da:00:00:00:00:01") and not s["random_mac"]("8c:86:dd:02:e2:80")

    records = [
        {"name": "Omada port", "maker": "TP-Link", "macs": ["8C-86-DD-02-E2-80"], "domains": ["device_tracker"]},
        {"name": "Kamera vstup dom", "maker": "TP-Link", "model": "C560WS", "area": "Dvor",
         "macs": ["8c:86:dd:02:e2:80"], "domains": ["binary_sensor", "camera"]},
        {"name": "Tlačidlo <b>", "macs": [], "url": "http://192.168.1.35", "domains": ["sensor"]},
        {"name": "Cloud", "macs": [], "url": "https://home.example.com/x", "domains": []},
    ]
    by_mac, by_ip = s["home_assistant"](records)
    assert by_mac["8c:86:dd:02:e2:80"]["name"] == "Kamera vstup dom" and by_mac["8c:86:dd:02:e2:80"]["kind"] == "camera"
    assert list(by_ip) == ["192.168.1.35"]
    assert s["home_assistant"](None) == ({}, {})

    tables = [
        {"192.168.1.71": "8c:86:dd:02:e2:80", "192.168.1.1": "aa:bb:cc:00:00:01", "192.168.1.35": "c8:c9:a3:70:3a:c1"},
        {"192.168.1.71": "8c:86:dd:02:e2:80", "192.168.1.99": "da:00:00:00:00:99"},
    ]
    clock = [1000]
    network = {"interface": "eno1", "gateway": "192.168.1.1", "address": "192.168.1.158", "mac": "11:22:33:44:55:66", "network": "192.168.1.0/24"}
    swept = []
    scanner = s["Scanner"](lambda: records, network=lambda: network, probe=swept.append,
                           table=lambda i, n: dict(tables.pop(0)), makers=lambda macs: {}, clock=lambda: clock[0])
    page = s["render"](t, e, root, token="tok")
    assert "Zatiaľ sa neskenovalo" in page and 'name="scan_token" value="tok"' in page
    assert "scan_token" not in s["render"](t, e, root)
    assert scanner.scan(root) == "ok" and swept == ["192.168.1.0/24"]
    data = s["load"](root)
    assert len(data["devices"]) == 4 and not any(x["new"] for x in data["devices"].values())
    assert data["devices"]["11:22:33:44:55:66"]["kind"] == "self"
    assert data["devices"]["aa:bb:cc:00:00:01"]["kind"] == "router"
    assert scanner.scan(root) == "busy"
    clock[0] += 60
    assert scanner.scan(root) == "ok"
    data = s["load"](root)
    assert data["devices"]["da:00:00:00:00:99"]["new"] and not data["devices"]["aa:bb:cc:00:00:01"]["online"]
    assert data["devices"]["8c:86:dd:02:e2:80"]["first"] == 1000

    assert s["names_by_ip"](root)["192.168.1.71"] == "Kamera vstup dom"
    lookup = names["Names"](dns=lambda ip: None, inventory=s["names_by_ip"])
    assert lookup.lookup(root, ["192.168.1.71", "192.168.1.158"]) == {"192.168.1.71": "Kamera vstup dom", "192.168.1.158": "Home Assistant"}
    names["save"](root, "192.168.1.71", "Moja kamera")
    assert lookup.lookup(root, ["192.168.1.71"]) == {"192.168.1.71": "Moja kamera"}

    typed = names["read"](root)
    page = s["render"](t, e, root, token="tok", typed=typed, name_token="nt")
    assert "Moja kamera" in page and "Neznáme zariadenie" in page and "Súkromná (náhodná) adresa" in page
    assert 'name="back" value="devices"' in page and "Tlačidlo <b>" not in page
    assert "Neodpovedajú (" in page and "Nové (1)" in page
    assert "192.168.1.99" not in s["render"](t, e, root, ("all", "kamera"), typed=typed)
    assert "Kamera" in s["render"](t, e, root, ("all", "dvor"), typed=typed)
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
                         table=lambda i, n: {"192.168.1.71": "8c:86:dd:02:e2:80"}, makers=lambda m: {}, clock=lambda: clock[0] + 200)
    assert quiet.scan(root) == "ok" and s["load"](root)["home"] is False

with tempfile.TemporaryDirectory() as d:
    gate = __import__("threading").Event()
    background = s["Scanner"](lambda: [], network=lambda: {"interface": "eno1", "network": "192.168.1.0/24"},
                              probe=lambda n: gate.wait(5), table=lambda i, n: {}, makers=lambda m: {})
    assert background.start(d) == "started" and background.running() and background.start(d) == "busy"
    assert "Skenujem" in s["render"](t, e, d, token="tok", running=True)
    gate.set()
    background.thread.join(5)
    assert background.last == "ok" and not background.running() and background.start(d) == "busy"

records = [
    {"name": "Samsung Washer (DA_WM)", "maker": "Samsung", "model": "DA_WM_TP1", "macs": ["aa:00:00:00:00:01"], "domains": ["switch"]},
    {"name": "Práčka", "model": "26K_REF_LCD", "macs": ["aa:00:00:00:00:02"], "domains": ["switch"]},
    {"name": "Dreamko", "maker": "Dreametech", "macs": ["aa:00:00:00:00:03"], "domains": ["camera", "vacuum"]},
    {"name": "Kŕmidlo", "maker": "manufacturer", "model": "model", "macs": ["aa:00:00:00:00:04"], "domains": ["camera"]},
    {"name": "Chladnička", "maker": "TP-Link", "model": "P110", "macs": ["aa:00:00:00:00:05"], "domains": ["switch"]},
]
by_mac = s["home_assistant"](records)[0]
assert [by_mac["aa:00:00:00:00:0%d" % i]["kind"] for i in range(1, 6)] == ["appliance", "appliance", "vacuum", "camera", "switch"]
assert by_mac["aa:00:00:00:00:04"]["maker"] == "" and by_mac["aa:00:00:00:00:04"]["model"] == ""
assert s["guess"]("Hangzhou Hikvision Digital Technology Co.,Ltd.")[1] == "Pravdepodobne kamera"
assert s["guess"]("Satellite Corp") is None and s["guess"]("TP-Link") is None
with tempfile.TemporaryDirectory() as d:
    s["store"](d, {"scanned": 1, "devices": {"aa:00:00:00:00:09": {"ip": "192.168.1.64", "online": True,
               "maker": "Zhejiang Dahua Technology Co., Ltd.", "kind": "", "name": ""}}})
    page = s["render"](t, e, d)
    assert "Pravdepodobne kamera" in page and "odhad podľa výrobcu" in page and "Neznáme (1)" in page

print("HACZE SCUTELIS SCANNER TESTS PASSED")
