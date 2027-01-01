"""What the passive capture really sees: only this computer, or other devices too. Counts addresses, keeps no content."""
import functools
import ipaddress
import json
import sqlite3
import subprocess
import time
from datetime import datetime
from pathlib import Path

HOME = tuple(ipaddress.ip_network(n) for n in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"))
MAX_ADDRESSES = 2000
DAY = 86400
SETTLE = 1800  # seconds before "nothing seen" means something
FEW = 3        # a switch floods a stray packet now and then; one or two devices prove nothing
SELF = "self"


def own_addresses(runner=subprocess.run):
    """Every address of this computer; empty when that cannot be found out, and then nothing is counted."""
    try:
        found = json.loads(runner(["ip", "-j", "addr"], capture_output=True, text=True, timeout=5, check=True).stdout)
        return frozenset(a["local"] for link in found for a in link.get("addr_info", []) if a.get("local"))
    except (OSError, ValueError, TypeError, AttributeError, subprocess.SubprocessError):
        return frozenset()


@functools.lru_cache(maxsize=20000)
def _place(value):
    """'home', 'internet', or None for everything that is not one device (broadcast, multicast, link-local)."""
    try:
        address = ipaddress.ip_address(value)
    except ValueError:
        return None
    if address.is_multicast or address.is_unspecified or address.is_loopback or address.is_link_local or value.endswith(".255"):
        return None
    if address.version == 4 and any(address in network for network in HOME):
        return "home"
    return "internet" if address.is_global else None


def seen_in(event, own):
    """Who a finished connection shows: [SELF], home addresses of other devices, or nothing."""
    flow = event.get("flow")
    source, destination = event.get("src_ip"), event.get("dest_ip")
    if not own or not isinstance(flow, dict) or not isinstance(source, str) or not isinstance(destination, str):
        return ()
    if source in own or destination in own:
        return (SELF,)
    # Both directions: a copy of real traffic, not a stray packet sent to every port.
    if not all(type(flow.get(k)) is int and flow[k] > 0 for k in ("pkts_toserver", "pkts_toclient")):
        return ()
    places = _place(source), _place(destination)
    return tuple(a for a, place in zip((source, destination), places) if place == "home") if all(places) else ()


def moment(event):
    try:
        return datetime.fromisoformat(event["timestamp"]).timestamp()
    except (KeyError, TypeError, ValueError):
        return None


def asked_by(event, own):
    """Home address of the device that asked this computer for the address of a name, else None."""
    dns, source = event.get("dns"), event.get("src_ip")
    if not isinstance(dns, dict) or dns.get("type") not in ("query", "request") or not isinstance(source, str):
        return None
    return source if event.get("dest_ip") in own and source not in own and _place(source) == "home" else None


TABLES = ("visibility", "visibility_names")  # whole connections, questions for names


def prepare(db):
    for table in TABLES:
        db.execute("CREATE TABLE IF NOT EXISTS " + table + " (address TEXT PRIMARY KEY,first REAL NOT NULL,last REAL NOT NULL)")


def save(db, found, table="visibility"):
    """found: {address: (first, last)} of one batch."""
    if found and table in TABLES:
        db.executemany("INSERT INTO " + table + " VALUES (?,?,?) ON CONFLICT(address) DO UPDATE SET first=min(first,excluded.first),last=max(last,excluded.last)",
                       [(address, *span) for address, span in found.items()])
        db.execute("DELETE FROM " + table + " WHERE address!=? AND address IN (SELECT address FROM " + table + " ORDER BY last DESC LIMIT -1 OFFSET ?)", (SELF, MAX_ADDRESSES))


def _rows(root, table, since):
    try:
        db = sqlite3.connect((Path(root) / "events/events.sqlite").resolve().as_uri() + "?mode=ro", uri=True, timeout=0.5)
        try:
            return db.execute("SELECT address,first FROM " + table + " WHERE last>=?", (since,)).fetchall()
        finally:
            db.close()
    except (sqlite3.Error, OSError):
        return []


def read(root, online=(), now=None, router=None):
    """online: addresses of the other devices found by the last scan; router: its address, when known."""
    now = now or time.time()
    since = now - DAY
    try:  # another card sees another part of the network
        since = max(since, (Path(root) / "status/interface-selection").stat().st_mtime)
    except OSError:
        pass
    online = set(online)

    def settled(rows):
        return bool(rows) and now - max(since, min(first for _, first in rows)) >= SETTLE

    rows = _rows(root, "visibility", since)
    devices = {address for address, _ in rows if address != SELF}
    seen = len(devices & online) if online else len(devices)
    if len(devices) < FEW or (online and not seen):
        level = "own" if settled(rows) else "measuring"
    else:
        level = "wide" if online and seen * 2 >= len(online) else "part"
    rows = _rows(root, "visibility_names", since)
    askers = {address for address, _ in rows if address != SELF}
    others = online - {router}  # a router asks for itself or for everybody, never as one of the devices
    asking = askers & others if others else askers - {router}
    return {"level": level, "seen": seen, "total": len(online),
            "names": "some" if asking else "none" if settled(rows) else "measuring", "asking": len(asking), "askable": len(others),
            "silent": sorted(others - askers, key=ipaddress.ip_address), "through_router": router in askers and len(asking) < FEW}


def render(t, e, data, called=None, listening=False):
    """called: {address: name} for the devices that do not ask."""
    called = called or {}

    def ratio(count, total):
        return str(count) + (t(" of ", " z ") + str(total) if total else "")

    def source(title, value, mark, text, more=""):
        return ('<div class="source"><b>' + title + '</b> <span class="' + mark + '">' + e(value) + "</span><p class=\"muted\">" + text + "</p>" + more + "</div>")

    measuring = t("finding out, about half an hour", "zisťujem, asi pol hodiny")
    out = '<section class="box" id="visibility"><h3>' + t("What SCUTELIS sees", "Čo SCUTELIS vidí") + "</h3>"
    out += source(t("Who is in the network", "Kto je v sieti"), t("found: ", "nájdené: ") + str(data["total"]) if data["total"] else t("not scanned yet", "ešte sa neskenovalo"),
                  "done" if data["total"] else "",
                  (t("New devices are usually noticed within a few minutes, as soon as they introduce themselves to the network. Automatic scanning has to be on.",
                     "Nové zariadenie si zvyčajne všimne do pár minút, keď sa v sieti ohlási. Musí byť zapnuté automatické skenovanie.") if listening else
                   t("New devices are found by scanning.", "Nové zariadenia nájde skenovanie.")) if data["total"] else
                  t("Scan the network on the Devices tab.", "Spusti skenovanie v záložke Zariadenia."))
    many = data["asking"] * 2 >= data["askable"] and data["asking"]
    if data["names"] == "some" and not data["through_router"]:
        text = t("It sees which names these devices ask Home Assistant for and reports the dangerous ones it recognises. The database keeps a name only with an alert; the temporary logs hold all of them until they are deleted.",
                 "Vidí, na aké názvy sa tieto zariadenia pýtajú Home Assistanta, a hlási nebezpečné, ktoré spozná. V databáze ostane názov iba pri incidente, v dočasných logoch sú všetky, kým sa logy nezmažú.")
    elif data["through_router"]:
        text = t("The router asks for the others, so it is not visible which device asked.", "Za ostatných sa pýta router, preto nevidno, ktoré zariadenie sa pýtalo.")
    elif data["names"] == "none":
        text = t("No device asks Home Assistant for names.", "Žiadne zariadenie sa na názvy nepýta Home Assistanta.")
    else:
        text = t("It counts devices that ask Home Assistant for names.", "Ráta zariadenia, ktoré sa na názvy pýtajú Home Assistanta.")
    more = ""
    if data["names"] == "some" and data["silent"]:
        listed = [(called.get(ip) + " (" + ip + ")") if called.get(ip) else ip for ip in data["silent"][:60]]
        more += ("<details><summary>" + t("Who did not ask in the last 24 hours", "Kto sa za posledných 24 hodín nepýtal") + " (" + str(len(data["silent"])) + ")</summary><p>"
                 + "<br>".join(e(x) for x in listed) + '</p><p class="muted">'
                 + t("Devices that stay at home, such as sensors and plugs, often do not need names. Others may use a different or encrypted service.",
                     "Zariadenia, ktoré nejdú na internet, napríklad senzory a zásuvky, názvy často nepotrebujú. Iné môžu používať inú alebo šifrovanú službu.") + "</p></details>")
    if data["names"] != "measuring" and not many:
        more += ("<details><summary>" + t("How to see names of more devices", "Ako vidieť názvy viacerých zariadení") + "</summary><ol>"
                 "<li>" + t("In Home Assistant install a DNS server, for example the app AdGuard Home. Skip this if you have one.",
                            "V Home Assistante nainštaluj DNS server, napríklad aplikáciu AdGuard Home. Ak ho máš, tento krok preskoč.") + "</li>"
                 "<li>" + t("Make sure Home Assistant always keeps the same address. In the DHCP settings of the router enter it as the DNS server.",
                            "Uisti sa, že Home Assistant má stále rovnakú adresu. V nastaveniach DHCP na routeri ju zadaj ako DNS server.") + "</li>"
                 "<li>" + t("Careful: when Home Assistant is not running, devices cannot look up names and the internet seems broken. A second DNS server in the router helps, but devices may use it at other times too.",
                            "Pozor: keď Home Assistant nebeží, zariadenia nenájdu názvy a internet sa javí ako nefunkčný. Pomôže druhý DNS server v routeri, zariadenia ho však môžu používať aj inokedy.") + "</li></ol></details>")
    out += source(t("Names devices ask for (DNS)", "Názvy, na ktoré sa zariadenia pýtajú (DNS)"),
                  measuring if data["names"] == "measuring" else t("only the router asks", "pýta sa iba router") if data["through_router"]
                  else t("none", "žiadne") if data["names"] == "none" else t("seen: ", "videné: ") + ratio(data["asking"], data["askable"]),
                  "done" if many and not data["through_router"] else "", text, more)
    value = {"measuring": measuring, "own": t("mostly Home Assistant", "hlavne Home Assistant")}.get(data["level"]) or t("seen: ", "videné: ") + ratio(data["seen"], data["total"])
    text = {"measuring": t("It compares whose connections reach this computer.", "Porovnáva, čie spojenia sa dostanú až k tomuto počítaču."),
            "own": t("It sees what Home Assistant sends and receives, but almost nothing between your other devices and the internet. It could miss an attack on another device.",
                     "Vidí, čo posiela a prijíma Home Assistant, ale takmer nič medzi ostatnými zariadeniami a internetom. Útok na iné zariadenie by nemusel zachytiť.")}.get(data["level"]) or t(
            "It cannot see communication that does not pass the watched cable, for example between two devices on the same Wi-Fi.",
            "Nevidí komunikáciu, ktorá nejde cez sledovaný kábel, napríklad medzi dvomi zariadeniami na tej istej Wi-Fi.")
    more = ""
    if data["level"] in ("own", "part"):
        more = ("<details><summary>" + t("How to see whole connections of other devices", "Ako vidieť celú komunikáciu ostatných zariadení") + "</summary><ol>"
                "<li>" + t("You need a switch or router that can copy traffic to another port. The manual calls it port mirroring or SPAN.",
                           "Potrebuješ switch alebo router, ktorý vie kopírovať prevádzku na iný port. V návode sa to volá zrkadlenie portu, port mirroring alebo SPAN.") + "</li>"
                "<li>" + t("Set it to copy the port that leads to your router to the port with Home Assistant.",
                           "Nastav ho tak, aby kopíroval port, ktorý vedie k routeru, na port, kde je zapojený Home Assistant.") + "</li>"
                "<li>" + t("Careful with a single network card: on some switches the port that receives the copy stops carrying normal traffic and Home Assistant would lose its connection. Check the manual first, or use a second card only for the copy.",
                           "Pozor pri jednej sieťovej karte: na niektorých switchoch port, ktorý prijíma kópiu, prestane prenášať bežnú prevádzku a Home Assistant by stratil spojenie. Najprv si to over v návode alebo použi druhú kartu iba na kópiu.") + "</li></ol></details>")
    return out + source(t("Whole connections", "Celá komunikácia"), value, "done" if data["level"] == "wide" else "", text, more) + "</section>"
