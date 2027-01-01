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


def prepare(db):
    db.execute("CREATE TABLE IF NOT EXISTS visibility (address TEXT PRIMARY KEY,first REAL NOT NULL,last REAL NOT NULL)")


def save(db, found):
    """found: {address: (first, last)} of one batch."""
    if found:
        db.executemany("INSERT INTO visibility VALUES (?,?,?) ON CONFLICT(address) DO UPDATE SET first=min(first,excluded.first),last=max(last,excluded.last)",
                       [(address, *span) for address, span in found.items()])
        db.execute("DELETE FROM visibility WHERE address!=? AND address IN (SELECT address FROM visibility ORDER BY last DESC LIMIT -1 OFFSET ?)", (SELF, MAX_ADDRESSES))


def read(root, online=(), now=None):
    """online: addresses of the other devices found by the last scan."""
    now = now or time.time()
    since = now - DAY
    try:  # another card sees another part of the network
        since = max(since, (Path(root) / "status/interface-selection").stat().st_mtime)
    except OSError:
        pass
    path = Path(root) / "events/events.sqlite"
    rows = []
    try:
        db = sqlite3.connect(path.resolve().as_uri() + "?mode=ro", uri=True, timeout=0.5)
        try:
            rows = db.execute("SELECT address,first FROM visibility WHERE last>=?", (since,)).fetchall()
        finally:
            db.close()
    except (sqlite3.Error, OSError):
        pass
    online = set(online)
    devices = {address for address, _ in rows if address != SELF}
    seen = len(devices & online) if online else len(devices)
    if len(devices) < FEW or (online and not seen):
        begun = max(since, min((first for _, first in rows), default=now))
        level = "own" if rows and now - begun >= SETTLE else "measuring"
    else:
        level = "wide" if online and seen * 2 >= len(online) else "part"
    return {"level": level, "seen": seen, "total": len(online)}


def render(t, e, data):
    of = str(data["seen"]) + (t(" of ", " z ") + str(data["total"]) if data["total"] else "")
    title, text = {
        "measuring": (t("Finding out what SCUTELIS sees", "Zisťujem, čo SCUTELIS vidí"),
                      t("This takes about half an hour after monitoring starts. Come back later.",
                        "Trvá to asi pol hodiny od zapnutia sledovania. Vráť sa neskôr.")),
        "own": (t("SCUTELIS sees mostly Home Assistant", "SCUTELIS vidí hlavne Home Assistant"),
                t("It sees what Home Assistant sends and receives, but almost nothing between your other devices and the internet. It could miss an attack on another device.",
                  "Vidí, čo posiela a prijíma Home Assistant, ale takmer nič medzi ostatnými zariadeniami a internetom. Útok na iné zariadenie by nemusel zachytiť.")),
        "part": (t("SCUTELIS sees part of your network", "SCUTELIS vidí časť tvojej siete"),
                 t("Devices whose communication it saw in the last 24 hours: ", "Zariadenia, ktorých komunikáciu videl za posledných 24 hodín: ") + of + "."),
        "wide": (t("SCUTELIS sees most of your network", "SCUTELIS vidí väčšinu tvojej siete"),
                 t("Devices whose communication it saw in the last 24 hours: ", "Zariadenia, ktorých komunikáciu videl za posledných 24 hodín: ") + of + "."),
    }[data["level"]]
    mark = {"wide": "done", "own": "suspect"}.get(data["level"], "")
    out = ('<section class="box" id="visibility"><h3>' + t("What SCUTELIS sees", "Čo SCUTELIS vidí") + '</h3><p class="' + mark + '">' + e(title) + "</p><p>" + e(text) + "</p>")
    if data["level"] in ("part", "wide"):
        out += '<p class="muted">' + t("It cannot see communication that does not pass the watched cable, for example between two devices on the same Wi-Fi.",
                                       "Nevidí komunikáciu, ktorá nejde cez sledovaný kábel, napríklad medzi dvomi zariadeniami na tej istej Wi-Fi.") + "</p>"
        if not data["total"]:
            out += "<p>" + t("Scan the network on the Devices tab to see how many devices that is out of all.",
                             "Spusti skenovanie v záložke Zariadenia a uvidíš, koľko zariadení to je zo všetkých.") + "</p>"
    if data["level"] in ("own", "part"):
        out += ("<details><summary>" + t("How to see more", "Ako vidieť viac") + "</summary><ol>"
                "<li>" + t("You need a switch or router that can copy traffic to another port. The manual calls it port mirroring or SPAN.",
                           "Potrebuješ switch alebo router, ktorý vie kopírovať prevádzku na iný port. V návode sa to volá zrkadlenie portu, port mirroring alebo SPAN.") + "</li>"
                "<li>" + t("Set it to copy the port that leads to your router to the port with Home Assistant.",
                           "Nastav ho tak, aby kopíroval port, ktorý vedie k routeru, na port, kde je zapojený Home Assistant.") + "</li>"
                "<li>" + t("Careful with a single network card: on some switches the port that receives the copy stops carrying normal traffic and Home Assistant would lose its connection. Check the manual first, or use a second card only for the copy.",
                           "Pozor pri jednej sieťovej karte: na niektorých switchoch port, ktorý prijíma kópiu, prestane prenášať bežnú prevádzku a Home Assistant by stratil spojenie. Najprv si to over v návode alebo použi druhú kartu iba na kópiu.") + "</li></ol><p>"
                + t("Without it SCUTELIS still watches Home Assistant and finds new devices in your network.",
                    "Aj bez toho SCUTELIS sleduje Home Assistant a nájde nové zariadenia v tvojej sieti.") + "</p></details>")
    return out + "</section>"
