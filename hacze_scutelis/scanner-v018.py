"""Home network inventory: who answers on the local network and what Home Assistant knows about it.

The scan sends one empty UDP datagram to every address of the home subnet. That makes the kernel ask
for the hardware address (ARP); no ports are probed and nothing is logged in to. It runs only when an
administrator presses the button.
"""
import csv
import fcntl
import html
import ipaddress
import json
import os
import re
import runpy
import socket
import struct
import tempfile
import threading
import time
from datetime import datetime
from pathlib import Path
from concurrent.futures import ThreadPoolExecutor
from urllib.parse import urlencode

PRIVATE = tuple(ipaddress.ip_network(n) for n in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"))
MAX_DEVICES = 2000
COOLDOWN = 20
NEW_FOR = 24 * 3600
SCHEDULES = (0, 1, 6, 24)
VIEWS = ("all", "unknown", "new", "offline", "suspect")
VENDOR_FILES = ("/usr/share/ieee-data/oui.csv", "/usr/share/ieee-data/mam.csv", "/usr/share/ieee-data/oui36.csv")
MAC = re.compile(r"(?:[0-9a-f]{2}:){5}[0-9a-f]{2}\Z")
dates = runpy.run_path(str(Path(__file__).with_name("dates-v020.py")))

# Read only: name, maker, model, room, hardware addresses and entity types of devices known to HA.
TEMPLATE = (
    "{%- set out = namespace(list=[]) -%}"
    "{%- for d in states | map(attribute='entity_id') | map('device_id') | reject('none') | unique -%}"
    "{%- set macs = (device_attr(d,'connections') or []) | list | selectattr('0','eq','mac') | map(attribute='1') | list -%}"
    "{%- set url = device_attr(d,'configuration_url') | string -%}"
    "{%- if macs or url.startswith('http') -%}"
    "{%- set out.list = out.list + [{'name': device_attr(d,'name_by_user') or device_attr(d,'name'),"
    " 'maker': device_attr(d,'manufacturer'), 'model': device_attr(d,'model'), 'area': area_name(d),"
    " 'macs': macs, 'url': url if url.startswith('http') else None,"
    " 'domains': device_entities(d) | map('regex_replace','[.].*$','') | unique | list}] -%}"
    "{%- endif -%}"
    "{%- endfor -%}"
    "{{ out.list | to_json }}"
)

# First match wins: the most telling entity type of a device.
KINDS = (("vacuum", "Vacuum cleaner", "Vysávač"), ("camera", "Camera", "Kamera"),
         ("appliance", "Home appliance", "Domáci spotrebič"),
         ("media_player", "TV or speaker", "TV alebo reproduktor"), ("climate", "Heating or cooling", "Kúrenie alebo klíma"),
         ("lock", "Lock", "Zámok"), ("fan", "Fan or air purifier", "Ventilátor alebo čistička"),
         ("cover", "Blind or gate", "Roleta alebo brána"), ("light", "Light", "Svetlo"),
         ("switch", "Switch or socket", "Vypínač alebo zásuvka"))
# A washer or fridge exposes switches too. Makers of appliances only are enough on their own; brands
# that build many things also need a telling name or model, so a smart plug called "Fridge" stays a plug.
APPLIANCE_ONLY = ("miele", "bsh", "whirlpool", "electrolux", "aeg", "liebherr", "gorenje", "beko", "arcelik", "candy")
APPLIANCE_MIXED = ("samsung", "lg", "bosch", "siemens", "haier", "hisense", "panasonic", "sharp", "midea")
APPLIANCE_WORD = re.compile(r"\b(washer|washing machine|refrigerator|fridge|freezer|dryer|dishwasher|oven|cooktop|hob)\b", re.I)
# Guesses from the maker, only for makers that mostly build one kind of device.
GUESSES = (
    (("hikvision", "dahua", "reolink", "axis communications", "amcrest", "foscam", "uniview", "hanwha vision",
      "hanwha techwin", "vivotek", "ezviz", "imou", "mobotix", "arlo", "tiandy", "annke", "lorex", "swann", "instar"),
     "Probably a camera", "Pravdepodobne kamera", "camera"),
    (("seiko epson", "brother industries", "kyocera document", "lexmark", "xerox", "ricoh", "pantum", "konica minolta"),
     "Probably a printer", "Pravdepodobne tlačiareň", "printer"),
    (("bambu lab", "tuozhu", "prusa"), "Probably a 3D printer", "Pravdepodobne 3D tlačiareň", "printer3d"),
    (("satel", "paradox", "ajax systems", "digital security controls", "jablotron", "risco", "pyronix", "texecom",
      "visonic"), "Probably an alarm system", "Pravdepodobne alarm", "alarm"),
    (("synology", "qnap", "asustor", "terramaster"), "Probably a network storage (NAS)", "Pravdepodobne dátové úložisko (NAS)", "nas"),
    (("ubiquiti", "mikrotik", "mikrotikls", "routerboard", "zyxel", "netgear"),
     "Probably network equipment", "Pravdepodobne sieťový prvok", "network"),
    (("sonos", "bose"), "Probably a speaker", "Pravdepodobne reproduktor", "media_player"),
    (("nintendo", "sony interactive"), "Probably a game console", "Pravdepodobne herná konzola", "console"),
    (("roborock", "irobot", "ecovacs", "dreame"), "Probably a robot vacuum", "Pravdepodobne robotický vysávač", "vacuum"),
    (("solaredge", "fronius", "sma solar", "goodwe", "growatt"), "Probably a solar inverter", "Pravdepodobne solárny menič", "solar"),
    (("raspberry pi",), "Probably a Raspberry Pi computer", "Pravdepodobne počítač Raspberry Pi", "computer"),
    (("espressif", "tuya", "shelly", "itead"), "Probably a smart home device", "Pravdepodobne prvok inteligentnej domácnosti", "smart"),
    (APPLIANCE_ONLY, "Probably a home appliance", "Pravdepodobne domáci spotrebič", "appliance"),
)
PLACEHOLDERS = ("manufacturer", "model", "unknown", "none")
# Types that only a guess can produce; the others come from KINDS.
GUESSED_KINDS = (("printer", "Printer", "Tlačiareň"), ("printer3d", "3D printer", "3D tlačiareň"),
                 ("alarm", "Alarm system", "Alarm"), ("nas", "Network storage (NAS)", "Dátové úložisko (NAS)"),
                 ("network", "Network equipment", "Sieťový prvok"), ("console", "Game console", "Herná konzola"),
                 ("solar", "Solar inverter", "Solárny menič"), ("computer", "Computer", "Počítač"),
                 ("smart", "Other smart home device", "Iný prvok inteligentnej domácnosti"),
                 ("phone", "Phone or tablet", "Telefón alebo tablet"))
# Common services only. Asked for one device at a time, after a click.
PORTS = {22: "SSH", 23: "Telnet", 80: "Web", 443: "Web (HTTPS)", 445: "SMB", 548: "AFP", 554: "RTSP", 631: "IPP",
         1883: "MQTT", 3389: "RDP", 5000: "5000", 5001: "5001", 6053: "ESPHome", 7000: "AirPlay", 8009: "Cast",
         8123: "Home Assistant", 9100: "Print", 32400: "Plex", 62078: "Apple sync"}
# (any of these ports is open, type, English, Slovak); the first match wins.
PORT_HINTS = (((9100, 631), "printer", "Probably a printer", "Pravdepodobne tlačiareň"),
              ((554,), "camera", "Probably a camera", "Pravdepodobne kamera"),
              ((62078,), "phone", "Probably an iPhone or iPad", "Pravdepodobne iPhone alebo iPad"),
              ((8009, 7000), "media_player", "Probably a TV or speaker", "Pravdepodobne TV alebo reproduktor"),
              ((6053,), "smart", "Probably an ESPHome device", "Pravdepodobne zariadenie ESPHome"),
              ((3389,), "computer", "Probably a Windows computer", "Pravdepodobne počítač s Windows"),
              ((445, 548), "computer", "Probably a computer or network storage", "Pravdepodobne počítač alebo dátové úložisko"),
              ((22, 8123, 32400), "computer", "Probably a computer or server", "Pravdepodobne počítač alebo server"))
TYPES = tuple(k for k, _, _ in KINDS + GUESSED_KINDS) + ("router", "self", "none")
FIXED_KINDS = {"self": ("Home Assistant", "Home Assistant"), "router": ("Router", "Router")}


def private(value):
    try:
        address = ipaddress.ip_address(value)
    except ValueError:
        return None
    return str(address) if address.version == 4 and any(address in n for n in PRIVATE) else None


def mac_of(value):
    value = str(value or "").strip().lower().replace("-", ":")
    return value if MAC.match(value) and value not in ("00:00:00:00:00:00", "ff:ff:ff:ff:ff:ff") else None


def default_route(path="/proc/net/route"):
    """(interface, gateway) of the preferred IPv4 default route, or (None, None)."""
    best = None
    try:
        for line in Path(path).read_text().splitlines()[1:]:
            fields = line.split()
            if len(fields) > 7 and fields[1] == "00000000" and fields[7] == "00000000":
                gateway = socket.inet_ntoa(struct.pack("<I", int(fields[2], 16)))
                if best is None or int(fields[6]) < best[0]:
                    best = (int(fields[6]), fields[0], gateway)
    except (OSError, ValueError, struct.error):
        pass
    return (best[1], best[2]) if best else (None, None)


def interface_address(name):
    """(address, netmask) of an interface."""
    request = struct.pack("256s", name.encode()[:15])
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as probe:
        return tuple(socket.inet_ntoa(fcntl.ioctl(probe.fileno(), code, request)[20:24]) for code in (0x8915, 0x891B))


def home_network():
    interface, gateway = default_route()
    if not interface:
        raise OSError("no default route")
    address, netmask = interface_address(interface)
    if not private(address):
        raise OSError("not a home network")
    network = ipaddress.ip_network(address + "/" + netmask, strict=False)
    if network.prefixlen < 22:  # larger networks: only the neighbourhood of this computer
        network = ipaddress.ip_network(address + "/24", strict=False)
    try:
        own_mac = mac_of(Path("/sys/class/net/" + interface + "/address").read_text())
    except OSError:
        own_mac = None
    return {"interface": interface, "gateway": gateway, "address": address, "mac": own_mac, "network": str(network)}


def sweep(network, pause=0.004, settle=2.0):
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sender:
        sender.setblocking(False)
        for host in ipaddress.ip_network(network).hosts():
            try:
                sender.sendto(b"", (str(host), 9))
            except OSError:
                pass
            time.sleep(pause)
    time.sleep(settle)


def neighbours(interface, network, path="/proc/net/arp"):
    """IP to hardware address of every neighbour that answered."""
    found = {}
    net = ipaddress.ip_network(network)
    for line in Path(path).read_text().splitlines()[1:]:
        fields = line.split()
        if len(fields) < 6 or fields[5] != interface:
            continue
        ip, mac = private(fields[0]), mac_of(fields[3])
        try:
            complete = int(fields[2], 16) & 2
        except ValueError:
            continue
        if ip and mac and complete and ipaddress.ip_address(ip) in net:
            found[ip] = mac
    return found


def vendors(macs, files=VENDOR_FILES):
    """Maker registered for the beginning of each hardware address (IEEE list shipped in the image)."""
    wanted = {}
    for mac in macs:
        digits = mac.replace(":", "").upper()
        for length in (9, 7, 6):
            wanted.setdefault(digits[:length], []).append((length, mac))
    best = {}
    for name in files:
        try:
            with open(name, newline="", encoding="utf-8", errors="replace") as stream:
                for row in csv.reader(stream):
                    if len(row) > 2 and row[1] in wanted:
                        for length, mac in wanted[row[1]]:
                            if length == len(row[1]) and length > best.get(mac, (0, ""))[0] and row[2] != "IEEE Registration Authority":
                                best[mac] = (length, " ".join(row[2].split())[:60])
        except OSError:
            continue
    return {mac: value for mac, (_, value) in best.items()}


def random_mac(mac):
    """Locally administered addresses are made up by the device (phone privacy, containers)."""
    return bool(int(mac[:2], 16) & 2)


def _text(value):
    return " ".join("".join(c for c in str(value or "") if c.isprintable()).split())[:60]


def host_name(value):
    """The name a device uses in the network. It chooses that name itself, so it is a hint and not a proof."""
    name = _text(value).split(".")[0][:40]
    plain = re.sub(r"[^0-9a-z]", "", name.lower())
    return "" if not plain or plain in ("unknown", "localhost", "none") or re.fullmatch(r"[0-9]+|[0-9a-f]{12}", plain) else name


def known_text(value):
    """Some integrations fill the field with a word like "manufacturer"."""
    value = _text(value)
    return "" if value.lower() in PLACEHOLDERS else value


def made_by(maker, words):
    lower = maker.lower()
    return any(re.search(r"\b" + re.escape(word) + r"\b", lower) for word in words)


def guess(maker):
    return next(((en, sk, key) for words, en, sk, key in GUESSES if made_by(maker, words)), None)


def appliance(maker, text):
    return made_by(maker, APPLIANCE_ONLY) or (made_by(maker, APPLIANCE_MIXED) and bool(APPLIANCE_WORD.search(text)))


def home_assistant(records):
    """Index Home Assistant devices by hardware address and by the address of their settings page."""
    by_mac, by_ip = {}, {}
    for record in records if isinstance(records, list) else []:
        if not isinstance(record, dict) or not _text(record.get("name")):
            continue
        domains = [str(d) for d in record.get("domains") or [] if isinstance(d, str)]
        kind = next((k for k, _, _ in KINDS if k in domains), "")
        if kind not in ("vacuum", "camera", "media_player", "climate", "fan") and appliance(
                _text(record.get("maker")), _text(record.get("name")) + " " + _text(record.get("model")).replace("_", " ")):
            kind = "appliance"
        info = {"name": _text(record.get("name")), "maker": known_text(record.get("maker")),
                "model": known_text(record.get("model")), "area": _text(record.get("area")), "kind": kind}
        rank = -next((i for i, (k, _, _) in enumerate(KINDS) if k == kind), len(KINDS))
        keys = [(by_mac, mac_of(m)) for m in record.get("macs") or []]
        match = re.match(r"https?://([0-9.]{7,15})(?=[:/]|\Z)", str(record.get("url") or ""))
        if match:
            keys.append((by_ip, private(match.group(1))))
        for index, key in keys:
            if key and (key not in index or rank > index[key][0]):
                index[key] = (rank, info)
    return {k: v for k, (_, v) in by_mac.items()}, {k: v for k, (_, v) in by_ip.items()}


def path_of(root):
    return Path(root) / "status/devices.json"


def load(root):
    try:
        value = json.loads(path_of(root).read_text())
        if isinstance(value, dict) and isinstance(value.get("devices"), dict):
            value["devices"] = {m: d for m, d in value["devices"].items()
                                if mac_of(m) == m and isinstance(d, dict) and private(d.get("ip"))}
            return value
    except (OSError, ValueError):
        pass
    return {"devices": {}}


def store(root, value):
    path = path_of(root)
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, temporary = tempfile.mkstemp(dir=path.parent, prefix=".devices-")
    try:
        with os.fdopen(fd, "w") as stream:
            json.dump(value, stream)
        os.replace(temporary, path)
    finally:
        if os.path.exists(temporary):
            os.unlink(temporary)


def merge(previous, found, known, network, now, maker_of=vendors, hosts=None):
    """Combine one scan with what was seen before and with Home Assistant."""
    by_mac, by_ip = known
    devices = dict(previous.get("devices", {}))
    first_scan = not previous.get("scanned")
    # When the inventory began: whatever appeared later is a newcomer for a day.
    since = previous.get("since") or min((d.get("first", now) for d in devices.values()), default=now)
    for device in devices.values():
        device["online"] = False
        device["new"] = False
    makers = maker_of(list(found.values()))
    seen = {}
    for ip, mac in sorted(found.items(), key=lambda item: ipaddress.ip_address(item[0])):
        seen.setdefault(mac, ip)  # one adapter with several addresses is one device
    for mac, ip in seen.items():
        old = devices.get(mac)
        info = by_mac.get(mac) or by_ip.get(ip) or {}
        kind = "self" if ip == network.get("address") else "router" if ip == network.get("gateway") else info.get("kind", "")
        devices[mac] = {
            "ip": ip, "online": True, "new": False,
            "first": old.get("first", now) if old else now, "last": now,
            "name": info.get("name", ""), "model": info.get("model", ""), "area": info.get("area", ""),
            "maker": info.get("maker") or makers.get(mac, ""), "kind": kind, "known": bool(info),
            "host": host_name((hosts or {}).get(mac)) or (old or {}).get("host", ""),
        }
    fresh = [mac for mac in seen if mac not in previous.get("devices", {}) and not first_scan]
    for device in devices.values():
        first = device.get("first", now)
        device["new"] = first > since and now - first < NEW_FOR
    if len(devices) > MAX_DEVICES:
        keep = sorted(devices, key=lambda m: devices[m].get("last", 0), reverse=True)[:MAX_DEVICES]
        devices = {m: devices[m] for m in keep}
    return {"scanned": now, "since": since, "network": network.get("network"), "devices": devices,
            "fresh": [mac for mac in fresh if mac in devices]}


STRANGER_PAUSE = 300  # seconds between scans caused by strangers


class Scanner:
    def __init__(self, records, network=home_network, probe=sweep, table=neighbours, makers=vendors, clock=time.time, announce=None, link=None, hosts=None, shown=None, dismiss=None, heard=None):
        self.records, self.network, self.probe, self.table = records, network, probe, table
        self.makers, self.clock = makers, clock
        self.announce, self.link, self.tried = announce, link, 0
        # hosts: names devices use in the network; shown: is our notification still there; dismiss: take it away.
        self.hosts, self.shown, self.dismiss = hosts, shown, dismiss
        # heard: devices that introduced themselves lately, {address: hardware address}.
        self.heard, self.called, self.asked_about = heard, 0, {}
        self.board = threading.Lock()
        self.lock = threading.Lock()
        self.last, self.thread = "", None

    def running(self):
        return self.lock.locked()

    def _recent(self, root):
        return 0 <= int(self.clock()) - load(root).get("scanned", 0) < COOLDOWN

    def start(self, root):
        """Scan in the background so the page can say that it is working. Returns "started" or "busy"."""
        if self._recent(root) or not self.lock.acquire(blocking=False):
            return "busy"
        self.last = ""

        def work():
            try:
                self.last = self._scan(root)
            finally:
                self.lock.release()

        self.thread = threading.Thread(target=work, daemon=True)
        self.thread.start()
        return "started"

    def tick(self, root):
        """Start the automatic scan when it is due."""
        every, now = schedule(root), int(self.clock())
        # A failing scan is retried at most every ten minutes.
        if not every or now - load(root).get("scanned", 0) < every * 3600 or now - self.tried < 600:
            return False
        self.tried = now
        return self.start(root) == "started"

    def notice_strangers(self, root):
        """Scan at once when a device nobody has seen before introduces itself. Needs automatic scanning to be on."""
        now = int(self.clock())
        if not self.heard or not schedule(root) or 0 <= now - self.called < STRANGER_PAUSE:
            return False
        data = load(root)
        if not data.get("scanned"):
            return False
        self.asked_about = {m: at for m, at in self.asked_about.items() if 0 <= now - at < 3600}
        strangers = set(self.heard().values()) - set(data["devices"]) - set(self.asked_about)
        if not strangers or self.start(root) != "started":
            return False
        self.called = now
        self.asked_about.update(dict.fromkeys(strangers, now))
        return True

    def scan(self, root):
        """Returns "ok", "busy" or "failed"; the previous list survives a failure."""
        if not self.lock.acquire(blocking=False):
            return "busy"
        try:
            return "busy" if self._recent(root) else self._scan(root)
        finally:
            self.lock.release()

    def _scan(self, root):
        try:
            previous = load(root)
            now = int(self.clock())
            network = self.network()
            self.probe(network["network"])
            found = self.table(network["interface"], network["network"])
            for ip, mac in (self.heard() if self.heard else {}).items():  # may sleep again before it is asked
                if mac not in found.values() and ipaddress.ip_address(ip) in ipaddress.ip_network(network["network"]):
                    found.setdefault(ip, mac)
            if network.get("mac"):
                found[network["address"]] = network["mac"]
            try:
                records = self.records()
            except Exception:  # without Home Assistant the list is still useful
                records = None
            try:
                hosts = self.hosts(found) if self.hosts else {}
            except Exception:  # names are optional
                hosts = {}
            result = merge(previous, found, home_assistant(records), network, now, self.makers, hosts)
            result["home"] = bool(records)
            store(root, result)
            if result["fresh"] and self.announce and schedule(root):
                try:
                    self._tell(root, result)
                except Exception:  # the list matters more than the message
                    pass
            return "ok"
        except Exception:  # the page must learn that the scan ended
            return "failed"


    def _tell(self, root, result):
        """One notification that grows, instead of a new one after every scan."""
        with self.board:
            still = self.shown() if self.shown else False
            # None: Home Assistant did not say, so rather repeat an item than lose it.
            waiting = [] if still is False else undecided(root, result)
            waiting = [m for m in waiting if m not in result["fresh"]] + result["fresh"]
            _store_waiting(root, waiting)
            self.announce(*notice(result, language(root), self.link, waiting))

    def settle(self, root):
        """After a decision the device leaves the notification; an empty notification goes away."""
        with self.board:
            before = _waiting(root)
            data = load(root)
            left = undecided(root, data)
            if left == before or not self.announce:
                return
            _store_waiting(root, left)
            if not self.shown or self.shown() is not True:  # dismissed by the user: do not bring it back
                return
            if left:
                self.announce(notice(dict(data, fresh=[]), language(root), self.link, left)[0], [])
            elif self.dismiss:
                self.dismiss()


def _waiting(root):
    try:
        value = json.loads((Path(root) / "status/device-notice.json").read_text())
        return [m for m in value if isinstance(m, str) and MAC.match(m)] if isinstance(value, list) else []
    except (OSError, ValueError):
        return []


def _store_waiting(root, macs):
    path = Path(root) / "status/device-notice.json"
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = path.with_suffix(".tmp")
    temporary.write_text(json.dumps(macs[-MAX_DEVICES:]))
    os.replace(temporary, path)


def undecided(root, data):
    """Announced devices the administrator has not decided about yet, oldest first."""
    done = trusted(root) | suspects(root)
    return [m for m in _waiting(root) if m in data["devices"] and m not in done]


def schedule(root):
    """Hours between automatic scans; 0 means off."""
    try:
        value = json.loads((Path(root) / "status/scan-settings.json").read_text())["every"]
        return value if type(value) is int and value in SCHEDULES else 0
    except (OSError, ValueError, KeyError, TypeError):
        return 0


def language(root):
    try:
        return json.loads((Path(root) / "status/scan-settings.json").read_text()).get("language", "en")
    except (OSError, ValueError, AttributeError):
        return "en"


def set_schedule(root, every, lang="en"):
    if every not in SCHEDULES:
        raise ValueError("invalid interval")
    path = Path(root) / "status/scan-settings.json"
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = path.with_suffix(".tmp")
    temporary.write_text(json.dumps({"every": every, "language": "sk" if lang == "sk" else "en"}))
    os.replace(temporary, path)


def notice(data, lang="en", link=None, listed=None):
    """Text for Home Assistant about newcomers (all listed ones), and one event per fresh device."""
    def plain(value):  # names come from the network and the message is rendered as Markdown
        return re.sub(r"[\[\]()<>`*_#|!\\]", " ", _text(value)).strip()

    events, lines, linked = [], [], False
    fresh = data.get("fresh", [])
    listed = list(reversed(fresh if listed is None else listed))
    for mac in list(dict.fromkeys(fresh[:20] + listed[:20])):
        d = data["devices"][mac]
        event = {"ip": d["ip"], "mac": mac, "name": plain(d.get("name")), "host": plain(d.get("host")), "maker": plain(d.get("maker")),
                 "model": plain(d.get("model")), "private_address": random_mac(mac),
                 "in_home_assistant": bool(d.get("known"))}
        url = link("/device/" + mac.replace(":", "-")) if link else None
        if url:
            event["url"], linked = url, True
        if mac in fresh:
            events.append(event)
        if mac not in listed:
            continue
        slovak = lang == "sk"
        about = event["name"] or event["host"] or event["maker"] or (("súkromná adresa" if slovak else "private address")
                                                    if event["private_address"] else ("neznáme" if slovak else "unknown"))
        first = dates["day_time"](d["first"], slovak, True) + " · " if type(d.get("first")) is int else ""
        lines.append((listed.index(mac), "- " + first + ("[**" + about + "**](" + url + ")" if url else "**" + about + "**") + " · " + d["ip"]
                      + ((" · už je v Home Assistante" if slovak else " · already in Home Assistant") if d.get("known") else "")))
    total = len(listed)
    lines = [text for _, text in sorted(lines)]
    if total > 10:
        lines = lines[:10] + ["- … +" + str(total - 10)]
    message = (("Nové v tvojej sieti:" if lang == "sk" else "New in your network:") + "\n\n" + "\n".join(lines)
               + "\n\n" + (("Klikni na zariadenie a rozhodni, či ho poznáš." if lang == "sk" else "Select a device to decide whether you know it.")
                            if linked else "HACZE SCUTELIS → " + ("Zariadenia" if lang == "sk" else "Devices")))
    return message, events


def _read_map(root, name):
    try:
        value = json.loads((Path(root) / "status" / name).read_text())
        return {k: v for k, v in value.items() if MAC.match(k)} if isinstance(value, dict) else {}
    except (OSError, ValueError):
        return {}


def _write_map(root, name, value):
    path = Path(root) / "status" / name
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = path.with_suffix(".tmp")
    temporary.write_text(json.dumps(dict(list(value.items())[-MAX_DEVICES:])))
    os.replace(temporary, path)


def trusted(root):
    """Devices the administrator says they know."""
    return set(_read_map(root, "known-devices.json"))


def suspects(root):
    """Devices the administrator marked as suspicious."""
    return set(_read_map(root, "suspect-devices.json"))


def decide(root, mac, choice):
    """Remember "know" or "suspect" for one device; "forget" removes either decision."""
    if mac not in load(root)["devices"]:
        raise ValueError("unknown device")
    if choice not in ("know", "suspect", "forget"):
        raise ValueError("unknown decision")
    for name, chosen in (("known-devices.json", "know"), ("suspect-devices.json", "suspect")):
        value = _read_map(root, name)
        if choice == chosen:
            value[mac] = True
        elif mac in value:
            del value[mac]
        else:
            continue
        _write_map(root, name, value)


def set_trusted(root, mac, yes):
    decide(root, mac, "know" if yes else "forget")


def port_open(ip, port):
    try:
        with socket.create_connection((ip, port), timeout=0.8):
            return True
    except OSError:
        return False


def probe(root, mac, check=port_open, clock=time.time):
    """Try the common ports of one device from the list; nothing is sent over the connection."""
    device = load(root)["devices"].get(mac)
    if not device:  # never an address chosen by the request
        raise ValueError("unknown device")
    with ThreadPoolExecutor(max_workers=len(PORTS)) as pool:
        found = [port for port, ok in zip(PORTS, pool.map(lambda port: check(device["ip"], port), PORTS)) if ok]
    value = _read_map(root, "device-probes.json")
    value.pop(mac, None)
    value[mac] = {"ports": found, "at": int(clock()), "ip": device["ip"]}
    _write_map(root, "device-probes.json", value)
    return found


def port_hint(ports):
    if 5000 in ports and 5001 in ports:
        return "Probably network storage (NAS)", "Pravdepodobne dátové úložisko (NAS)", "nas"
    for wanted, kind, en, sk in PORT_HINTS:
        if set(wanted) & set(ports):
            return en, sk, kind
    return None


def names_by_ip(root):
    """Names Home Assistant gave to scanned devices, for the alert list."""
    result = {}
    for device in sorted(load(root)["devices"].values(), key=lambda d: d.get("last", 0)):
        # The device seen last at an address has it; an older one must not lend it a name.
        result[device["ip"]] = "Home Assistant" if device.get("kind") == "self" else _text(device.get("name"))
    return {ip: name for ip, name in result.items() if name}


def names_by_mac(root):
    """The best automatic name of every device, wherever it is now."""
    names = {mac: "Home Assistant" if d.get("kind") == "self" else _text(d.get("name")) or _text(d.get("host"))
             for mac, d in load(root)["devices"].items()}
    return {mac: name for mac, name in names.items() if name}


def hosts_by_ip(root):
    """Names devices use in the network, when nothing better is known."""
    hosts = {d["ip"]: _text(d.get("host")) for d in sorted(load(root)["devices"].values(), key=lambda d: d.get("last", 0))}
    return {ip: name for ip, name in hosts.items() if name}


def parse_params(fields):
    if set(fields) - {"dv", "dq", "dr", "dt", "dp", "do"} or any(len(v) != 1 for v in fields.values()):
        raise ValueError("invalid filters")
    view = fields.get("dv", ["all"])[0]
    search = fields.get("dq", [""])[0]
    kind = fields.get("dt", [""])[0]
    if view not in VIEWS or len(search) > 100 or (kind and kind not in TYPES):
        raise ValueError("invalid filters")
    checked, opened = fields.get("dp", [""])[0], fields.get("do", [""])[0]
    if any(value and not MAC.match(value) for value in (checked, opened)):
        raise ValueError("invalid filters")
    return (view, search, kind) + ((checked, opened) if opened else (checked,) if checked else ())


def device_action(e, token, mac, value, label):
    return ('<form method="post" action="./device"><input type="hidden" name="scan_token" value="' + e(token)
            + '"><input type="hidden" name="mac" value="' + e(mac) + '"><input type="hidden" name="action" value="'
            + value + '"><button type="submit">' + label + "</button></form>")


def test_form(t, e, token, back):
    return ('<form method="post" action="./notify-test"><input type="hidden" name="alert_token" value="' + e(token)
            + '"><input type="hidden" name="back" value="' + back + '"><button type="submit">'
            + t("Send a test notification", "Poslať skúšobné upozornenie") + "</button></form>")


def decisions(t, e, token, row):
    """Buttons for what the administrator thinks of one device."""
    out = ""
    if not row["trusted"]:
        out += device_action(e, token, row["mac"], "know", t("I know this device", "Poznám toto zariadenie"))
    if not row["suspect"]:
        out += device_action(e, token, row["mac"], "suspect", t("Suspicious", "Podozrivé"))
    if row["trusted"]:
        out += device_action(e, token, row["mac"], "forget", t("I do not know it after all", "Predsa ho nepoznám"))
    elif row["suspect"]:
        out += device_action(e, token, row["mac"], "forget", t("Cancel the suspicion", "Zrušiť podozrenie"))
    return out


def name_form(t, e, name_token, ip, typed, mac):
    return ('<form class="rename" method="post" action="./names"><input type="hidden" name="alert_token" value="'
            + e(name_token) + '"><input type="hidden" name="back" value="devices"><input type="hidden" name="ip" value="' + e(mac) + '">'
            '<input type="text" name="label" maxlength="40" value="' + e(typed.get(mac) or typed.get(ip, "")) + '" placeholder="'
            + t("Your name for it", "Tvoj názov pre zariadenie") + '" aria-label="' + t("Name for ", "Názov pre ") + e(ip) + '">'
            '<button type="submit">' + t("Save name", "Uložiť názov") + "</button></form>")


def render(t, e, root, params=("all", ""), token="", typed=None, message="", name_token="", running=False, saved=False, followed=False):
    view, search = params[:2]
    selected = params[2] if len(params) > 2 else ""
    data = load(root)
    typed = typed or {}
    kinds = {k: t(en, sk) for k, en, sk in KINDS}
    kinds.update({k: t(*v) for k, v in FIXED_KINDS.items()})

    def link(**changes):
        values = {"dv": view, "dq": search, "dt": selected}
        values.update(changes)
        return "./?" + urlencode({k: v for k, v in values.items() if v}) + "#devices"

    slovak = t("en", "sk") == "sk"
    mine_known, suspected, probes = trusted(root), suspects(root), _read_map(root, "device-probes.json")

    def when(value):
        return dates["day_time"](value, slovak, True) if type(value) is int else "—"

    out = ""
    if message == "failed":
        out += '<p role="alert">' + t("The scan failed. No home network was found.",
                                       "Skenovanie zlyhalo. Nenašla sa domáca sieť.") + "</p>"
    elif message == "busy":
        out += '<p role="status">' + t("A scan has just run. Try again in a moment.",
                                        "Skenovanie práve prebehlo. Skús to o chvíľu.") + "</p>"
    if running:
        out += ('<p role="status" class="scanning"><span class="spinner" aria-hidden="true"></span>'
                + t("Scanning the network… the list refreshes by itself.", "Skenujem sieť… zoznam sa obnoví sám.") + "</p>")
        if token:
            out += '<button type="button" disabled>' + t("Scanning…", "Skenujem…") + "</button>"
    elif token:
        out += ('<form method="post" action="./scan"><input type="hidden" name="scan_token" value="' + e(token) + '">'
                '<button type="submit">' + t("Scan network", "Skenovať sieť") + "</button></form>")
    every = schedule(root)
    if token:
        labels_every = {0: t("Off", "Vypnuté"), 1: t("Every hour", "Každú hodinu"), 6: t("Every 6 hours", "Každých 6 hodín"),
                        24: t("Once a day", "Raz denne")}
        out += ('<form class="filters schedule" method="post" action="./scan-every"><input type="hidden" name="scan_token" value="' + e(token)
                + '"><label>' + t("Scan automatically and tell me about new devices", "Skenovať automaticky a upozorniť na nové zariadenia")
                + ' <select name="every">' + "".join(
                    '<option value="' + str(k) + '"' + (" selected" if k == every else "") + ">" + v + "</option>"
                    for k, v in labels_every.items())
                + '</select></label><button type="submit">' + t("Save", "Uložiť") + "</button></form>")
        if isinstance(saved, str):  # a finished sentence from the page
            out += saved
        elif saved:
            out += ('<p role="status" class="done">✓ ' + t("Saved at ", "Uložené o ") + dates["clock"](int(time.time()), slovak) + ". "
                    + ("" if every else t("Automatic scanning is off.", "Automatické skenovanie je vypnuté.")) + "</p>")
        if name_token:
            out += test_form(t, e, name_token, "devices")
        if every:
            upcoming = dates["clock"](max(data.get("scanned", 0) + every * 3600, int(time.time())), slovak)
            out += '<p role="status">' + t("Automatic scan is on. The next one is at ",
                                           "Automatické skenovanie je zapnuté. Ďalšie bude o ") + upcoming + ".</p>"
            out += '<p class="muted">' + t(
                "A new device shows up as a notification in Home Assistant and as the event hacze_scutelis_new_device for your automations.",
                "Nové zariadenie sa ukáže ako upozornenie v Home Assistante a ako udalosť hacze_scutelis_new_device pre tvoje automatizácie.") + "</p>"
    if not data.get("scanned"):
        return out + ('<p class="muted">' + t(
            "No scan yet. Scanning asks every address in your home network whether someone is there. It does not probe ports or change anything.",
            "Zatiaľ sa neskenovalo. Skener sa opýta každej adresy v tvojej domácej sieti, či tam niekto je. Neskúša porty a nič nemení.") + "</p>")
    rows = []
    for mac, device in data["devices"].items():
        ip = device["ip"]
        mine = typed.get(mac) or (typed.get(ip) if device.get("online") else None)
        maker = _text(device.get("maker"))
        kind = kinds.get(device.get("kind"), "")
        if not maker and random_mac(mac):
            maker = t("Private (random) address", "Súkromná (náhodná) adresa")
        name = mine or ("Home Assistant" if device.get("kind") == "self" else _text(device.get("name")))
        unknown = not (name or device.get("kind") == "router" or mac in mine_known)
        found = None if kind or device.get("kind") == "router" else guess(maker)
        probed = probes.get(mac) if isinstance(probes.get(mac), dict) and probes[mac].get("ip") == ip else None
        by_port = None
        if probed and not kind and device.get("kind") != "router" and (not found or found[2] == "smart"):
            by_port = port_hint(probed.get("ports", []))
            found = by_port or found
        hint = t(*found[:2]) if found else ""
        category = found[2] if found else device.get("kind") or "none"
        if hint:
            kind = hint + (t(" (guessed from open ports)", " (odhad podľa portov)") if by_port
                           else t(" (guessed from the maker)", " (odhad podľa výrobcu)"))
        host = "" if name else _text(device.get("host"))
        rows.append({"mine": bool(mine), "host": host, "label": name or host, "probed": probed, "trusted": mac in mine_known, "suspect": mac in suspected, "hint": hint, "category": category, "mac": mac, "ip": ip, "device": device, "name": name, "kind": kind, "maker": maker, "unknown": unknown})
    test = {"all": lambda r: r["device"].get("online"), "unknown": lambda r: r["device"].get("online") and r["unknown"],
            "new": lambda r: r["device"].get("new"), "offline": lambda r: not r["device"].get("online"),
            "suspect": lambda r: r["suspect"]}
    labels = {"all": t("Online", "Pripojené"), "unknown": t("Unknown", "Neznáme"), "new": t("New", "Nové"),
              "offline": t("Not responding", "Neodpovedajú"), "suspect": t("Suspicious", "Podozrivé")}
    out += '<p class="muted">' + t("Last scan", "Posledné skenovanie") + ": " + e(when(data["scanned"])) + " · " + e(data.get("network")) + "</p>"
    if not data.get("home", True):
        out += '<p role="status">' + t("Home Assistant did not answer, so names from it are missing.",
                                        "Home Assistant neodpovedal, preto chýbajú názvy z neho.") + "</p>"
    checked = params[3] if len(params) > 3 else ""
    opened = params[4] if len(params) > 4 else ""
    if opened and not any(r["mac"] == opened for r in rows):
        out += '<p role="status">' + t("This device is no longer in the list.", "Toto zariadenie už nie je v zozname.") + "</p>"
    for row in rows:
        if row["mac"] != opened:
            continue
        device = row["device"]
        facts = " · ".join(x for x in (row["ip"], row["mac"], row["kind"], row["maker"], _text(device.get("area"))) if x)
        out += ('<div class="result" role="status"><b>' + e(row["label"] or t("Unknown device", "Neznáme zariadenie")) + "</b><p>" + e(facts)
                + "</p><p>" + t("First seen", "Prvýkrát videné") + ": " + e(when(device.get("first"))) + " · "
                + (t("Known from Home Assistant", "Známe z Home Assistantu") if device.get("known") else t("Not in Home Assistant", "Nie je v Home Assistante")) + "</p>")
        if row["trusted"]:
            out += "<p>✓ " + t("You marked it as a device you know.", "Označené ako zariadenie, ktoré poznáš.") + "</p>"
        elif row["suspect"]:
            out += '<p class="suspect">' + t(
                "You marked it as suspicious. SCUTELIS does not disconnect it. Block it in your router and change the Wi-Fi password if nobody at home knows it.",
                "Označené ako podozrivé. SCUTELIS ho neodpojí. Ak ho doma nikto nepozná, zablokuj ho v routeri a zmeň heslo Wi-Fi.") + "</p>"
        elif token:
            out += "<p>" + t("Do you know this device?", "Poznáš toto zariadenie?") + "</p>"
        if token:
            out += '<div class="actions">' + decisions(t, e, token, row)
            if device.get("online"):
                out += device_action(e, token, row["mac"], "probe", t("Check common ports", "Preveriť bežné porty"))
            out += "</div>"
        if name_token and device.get("online"):
            out += name_form(t, e, name_token, row["ip"], typed, row["mac"])
        out += ('<p><a href="' + e("./?" + urlencode({"av": "all", "ap": "all", "aq": row["mac"] if followed else row["ip"]}) + "#history") + '">'
                + t("Show its alerts", "Zobraziť jeho incidenty") + '</a> · <a href="' + e(link()) + '">' + t("Close", "Zavrieť") + "</a></p></div>")
    for row in rows:
        if row["mac"] != checked or not row["probed"]:
            continue
        ports = row["probed"].get("ports", [])
        listed = ", ".join(str(p) + " " + PORTS[p] for p in ports if p in PORTS)
        verdict = port_hint(ports)
        if verdict:
            meaning = t(*verdict[:2]) + "."
        elif ports:
            meaning = t("These services do not tell what kind of device it is.", "Z týchto služieb sa nedá určiť, aké je to zariadenie.")
        else:
            meaning = t("No common service answered. That is usual for phones, sensors and smart plugs and is not a problem by itself.",
                        "Neodpovedala žiadna bežná služba. Pri telefónoch, senzoroch a smart zásuvkách je to obvyklé a samo osebe to nie je problém.")
        if 23 in ports:
            meaning += " " + t("Telnet sends passwords unencrypted.", "Telnet posiela heslá nešifrovane.")
        title = row["label"] or t("Unknown device", "Neznáme zariadenie")
        out += ('<div class="result" role="status"><b>✓ ' + t("Check finished", "Preverenie dokončené") + " · " + e(dates["clock"](row["probed"].get("at", 0), slovak))
                + "</b><p>" + e(title) + " · " + e(row["ip"]) + " · " + e(row["maker"] or "—") + "</p><p>"
                + t("Open ports", "Otvorené porty") + ": " + e(listed or t("none of the common ones", "žiadny z bežných"))
                + "</p><p>" + e(meaning) + "</p>")
        if token and row["device"].get("online"):
            out += '<div class="actions">' + decisions(t, e, token, row) + "</div>"
        if name_token and row["device"].get("online"):
            out += name_form(t, e, name_token, row["ip"], typed, row["mac"])
        out += '<p><a href="' + e(link()) + '">' + t("Close the result", "Zavrieť výsledok") + "</a></p></div>"
    needle = search.strip().lower()
    if needle:  # before counting, so that every number matches what the list shows
        rows = [r for r in rows if needle in " ".join(
            [r["ip"], r["mac"], r["label"], r["kind"], r["maker"], r["device"].get("model", ""), r["device"].get("area", "")]).lower()]
    types = {k: t(en, sk) for k, en, sk in KINDS + GUESSED_KINDS}
    types.update({"router": "Router", "self": "Home Assistant", "none": t("Type not determined", "Neurčený typ")})
    counts = {}
    for row in rows:
        if test[view](row):
            counts[row["category"]] = counts.get(row["category"], 0) + 1
    order = sorted((k for k in TYPES if counts.get(k) or k == selected), key=lambda k: (k == "none", types[k]))
    choices = '<option value="">' + t("All types", "Všetky typy") + "</option>" + "".join(
        '<option value="' + k + '"' + (" selected" if k == selected else "") + ">" + e(types[k]) + " (" + str(counts.get(k, 0)) + ")</option>"
        for k in order)
    if selected:
        rows = [r for r in rows if r["category"] == selected]
    out += ('<form class="filters" method="get" action="./#devices"><input type="hidden" name="dv" value="' + e(view) + '">'
            '<input type="search" name="dq" maxlength="100" value="' + e(search) + '" aria-label="' + t("Search", "Hľadať")
            + '" placeholder="' + t("Search name, IP, maker or room…", "Hľadať názov, IP, výrobcu alebo miestnosť…") + '">'
            '<select name="dt" aria-label="' + t("Device type", "Typ zariadenia") + '">' + choices + "</select>"
            '<button type="submit">' + t("Filter", "Filtrovať") + "</button></form>")
    out += '<p class="chips">' + "".join(
        '<a href="' + e(link(dv=v)) + '"' + (' class="on" aria-current="true"' if v == view else "") + ">" + e(labels[v])
        + " (" + str(sum(1 for r in rows if test[v](r))) + ")</a>" for v in VIEWS
        if v != "suspect" or view == v or any(r["suspect"] for r in rows)) + "</p>"
    shown = [r for r in rows if test[view](r)]
    shown.sort(key=lambda r: ipaddress.ip_address(r["ip"]))
    if search:
        out += '<p><a href="' + e(link(dq="")) + '">' + t("Clear search", "Zrušiť hľadanie") + "</a></p>"
    if not shown:
        out += "<p>" + t("Nothing matches.", "Nič nezodpovedá filtru.") + "</p>"
    for index, row in enumerate(shown):
        device = row["device"]
        if row["label"]:
            title = row["label"]
        elif row["device"].get("kind") == "router":
            title = "Router"
        else:
            title = (row["hint"] if row["unknown"] else "") or t("Unknown device", "Neznáme zariadenie")
        shown_kind = "" if row["kind"] == title or (row["hint"] and (row["name"] or row["hint"] == title)) else row["kind"]
        about = " · ".join(x for x in (shown_kind, row["maker"]) if x) or "—"
        source = (t("Recognised from the network", "Rozpoznané zo siete") if device.get("kind") in FIXED_KINDS and not (row["mine"] or device.get("known"))
                  else t("Your name", "Tvoj názov") if row["mine"]
                  else t("Known from Home Assistant", "Známe z Home Assistantu") if device.get("known")
                  else t("The name the device uses in your network", "Názov, ktorý zariadenie hlási v sieti") if row["host"]
                  else t("Not in Home Assistant", "Nie je v Home Assistante"))
        facts = [(t("IP address", "IP adresa"), row["ip"]), (t("Hardware (MAC) address", "Hardvérová (MAC) adresa"), row["mac"]),
                 (t("Type", "Typ"), row["kind"]), (t("Maker", "Výrobca"), row["maker"]), (t("Model", "Model"), device.get("model")),
                 (t("Room", "Miestnosť"), device.get("area")), (t("Source of the name", "Odkiaľ to viem"), source),
                 (t("First seen", "Prvýkrát videné"), when(device.get("first"))), (t("Last seen", "Naposledy videné"), when(device.get("last")))]
        if row["trusted"]:
            facts.append((t("Confirmed", "Potvrdené"), t("You know this device", "Toto zariadenie poznáš")))
        if row["suspect"]:
            facts.append((t("Your decision", "Tvoje rozhodnutie"), t("Suspicious", "Podozrivé")))
        if row["probed"]:
            listed = ", ".join(str(p) + " " + PORTS[p] for p in row["probed"].get("ports", []) if p in PORTS)
            facts.append((t("Open ports", "Otvorené porty"),
                          (listed or t("none of the common ones", "žiadny z bežných")) + " (" + when(row["probed"].get("at")) + ")"))
        body = "<table>" + "".join("<tr><th>" + e(k) + "</th><td>" + e(v or "—") + "</td></tr>" for k, v in facts) + "</table>"
        body += ('<p><a href="' + e("./?" + urlencode({"av": "all", "ap": "all", "aq": row["mac"] if followed else row["ip"]}) + "#history") + '">'
                 + t("Show its alerts", "Zobraziť jeho incidenty") + "</a></p>")
        if token and (device.get("online") or row["suspect"]):
            body += '<div class="actions">'
            if row["trusted"] or row["suspect"] or row["unknown"] or device.get("new"):
                body += decisions(t, e, token, row)
            if device.get("online"):
                body += device_action(e, token, row["mac"], "probe", t("Check common ports", "Preveriť bežné porty"))
            body += "</div>"
        if name_token and device.get("online"):
            body += name_form(t, e, name_token, row["ip"], typed, row["mac"])
        target = "device-" + str(index)
        badge = ('<span class="level suspect">● ' + t("Suspicious", "Podozrivé") + "</span>" if row["suspect"]
                 else '<span class="level new">● ' + t("New", "Nové") + "</span>" if device.get("new")
                 else '<span class="level">● ' + t("Online", "Pripojené") + "</span>" if device.get("online")
                 else '<span class="level off">○ ' + t("Silent", "Neodpovedá") + "</span>")
        out += ('<button type="button" class="alert device" popovertarget="' + target + '">' + badge
                + '<span class="when">' + e(row["ip"]) + '</span><span class="title">' + e(title) + '</span><span class="who">' + e(about)
                + '</span><span class="count muted">' + e(device.get("area") or "") + "</span></button>"
                + '<div class="detail" id="' + target + '" popover><div class="head"><strong>' + e(title) + "</strong>"
                + '<button type="button" popovertarget="' + target + '" popovertargetaction="hide" aria-label="' + t("Close", "Zavrieť")
                + '">✕</button></div>' + body + "</div>")
    out += '<p class="muted">' + t(
        "Devices in other networks or VLANs and sleeping devices may be missing.",
        "Zariadenia v iných sieťach či VLAN a spiace zariadenia tu môžu chýbať.") + "</p>"
    return out
