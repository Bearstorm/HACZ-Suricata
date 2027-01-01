"""Filtered, grouped alert list. Reads alerts read-only; hiding only changes what is shown."""
import bisect
import ipaddress
import json
import os
import re
import runpy
import sqlite3
import tempfile
from datetime import datetime, timedelta, timezone
from pathlib import Path
from urllib.parse import urlencode

dates = runpy.run_path(str(Path(__file__).with_name("dates-v020.py")))
addresses = runpy.run_path(str(Path(__file__).with_name("addresses-v020.py")))
UNKNOWN = addresses["UNKNOWN"]

WINDOW = 200000
SHOWN = 100
MAX_HIDDEN = 200
FORWARD_WITHIN = 3  # seconds between a question and the DNS server passing it on
VIEWS = ("important", "high", "low", "technical", "all", "hidden")
NAMES_SHOWN = 10
PERIODS = {"1h": 1, "24h": 24, "7d": 168, "all": None}

# (needles that must all occur in the lowercased signature, title, what, worry, action)
# Each text is (English, Slovak). Order matters: the first match wins.
# Endings that ordinary services use every day. A question for one of them says nothing by itself.
ROUTINE_ENDINGS = (".cc", ".to", ".biz")
ROUTINE = re.compile(r"et (dns|info observed dns) query (for|to) (" + "|".join(re.escape(x) for x in ROUTINE_ENDINGS) + r") tld\Z")

KNOWN = tuple(
    ((ending + " tld",), ("Question for an address ending in " + ending, "Dopyt na adresu s koncovkou " + ending),
     ("A device asked for the address of a website or service with this ending.", "Zariadenie sa pýtalo na adresu stránky alebo služby s touto koncovkou."),
     ("Usually not. Ordinary services use it, for example the clouds of smart devices, but so do fraudsters.",
      "Zvyčajne nie. Používajú ju bežné služby, napríklad cloudy inteligentných zariadení, ale aj podvodníci."),
     ("Nothing, unless you do not know the device or it asks unusually often.",
      "Nič, ak to zariadenie poznáš a nepýta sa nezvyčajne často."))
    for ending in ROUTINE_ENDINGS) + (
    (("dns query", ".top domain"), ("Question for an address ending in .top", "Dopyt na adresu s koncovkou .top"),
     ("A device asked for the address of a website or service with this ending.", "Zariadenie sa pýtalo na adresu stránky alebo služby s touto koncovkou."),
     ("Not by itself. Fraudsters like this ending, but advertising and some ordinary services use it too.",
      "Samo osebe nie. Podvodníci majú túto koncovku radi, používa ju však aj reklama a niektoré bežné služby."),
     ("Look at the name. If you do not know it, find out which app on that device uses it.",
      "Pozri si názov. Ak ho nepoznáš, zisti, ktorá aplikácia na tom zariadení ho používa.")),
    (("dynamic_dns",), ("Question for a dynamic DNS service", "Dopyt na službu dynamického DNS"),
     ("A device asked for an address that follows a changing home connection, for example no-ip.",
      "Zariadenie sa pýtalo na adresu, ktorá sleduje meniace sa domáce pripojenie, napríklad no-ip."),
     ("Fine if you or the device use it for remote access. Malware uses such addresses too.",
      "V poriadku, ak ju ty alebo zariadenie používate na vzdialený prístup. Takéto adresy však používa aj škodlivý softvér."),
     ("Check the remote access settings of that device. If nobody set it up, look closer.",
      "Skontroluj na zariadení nastavenie vzdialeného prístupu. Ak ho nikto nenastavil, pozri sa na to bližšie.")),
    (("openai api domain",), ("Question for the OpenAI service", "Dopyt na službu OpenAI"),
     ("A device asked for the address of the OpenAI artificial intelligence service.", "Zariadenie sa pýtalo na adresu služby umelej inteligencie OpenAI."),
     ("No, if you use an assistant or an app with this service.", "Nie, ak používaš asistenta alebo aplikáciu s touto službou."),
     ("Check it only if nothing in your home should use it.", "Prever to, iba ak by ju u teba doma nemalo používať nič.")),
    (("passwd", "cleartext"), ("Password sent without encryption", "Heslo poslané bez šifrovania"),
     ("A device sent a password in readable form.", "Zariadenie poslalo heslo v čitateľnej podobe."),
     ("Anyone listening on your network could read it.", "Kto odpočúva tvoju sieť, môže ho prečítať."),
     ("Turn on HTTPS in that service, then change the password.", "Zapni v tej službe HTTPS a potom zmeň heslo.")),
    (("xiaomi", "leakage"), ("Possible Xiaomi data sharing (DNS)", "Možné odosielanie údajov Xiaomi (DNS)"),
     ("A name lookup matched a domain linked to Xiaomi data collection.", "Dopyt na meno sa zhoduje s doménou spájanou so zberom údajov Xiaomi."),
     ("It is informational. It does not prove that data left your network.", "Je to informácia. Nedokazuje, že údaje opustili tvoju sieť."),
     ("If you do not want this, limit data sharing in the settings of the device. An ad blocker for the whole network, for example AdGuard Home, can block the name.", "Ak to nechceš, obmedz zdieľanie údajov v nastaveniach zariadenia. Názov vie zablokovať aj blokovanie reklám pre celú sieť, napríklad AdGuard Home.")),
    (("invalid checksum",), ("Packet with a wrong checksum", "Paket s chybným kontrolným súčtom"),
     ("The packet did not match its own checksum.", "Paket nesedí so svojím kontrolným súčtom."),
     ("Usually harmless, often caused by network card features.", "Zvyčajne neškodné, často to spôsobujú funkcie sieťovej karty."),
     ("Nothing, unless one device also has connection problems.", "Nič, ak to zariadenie nemá aj problémy so spojením.")),
    (("suricata stream",), ("Irregular connection", "Neobvyklý priebeh spojenia"),
     ("The engine saw packets that do not fit a normal connection.", "Program videl pakety, ktoré nezapadajú do bežného spojenia."),
     ("Usually harmless, for example lost or repeated packets.", "Zvyčajne neškodné, napríklad stratené alebo opakované pakety."),
     ("Watch it only if it grows suddenly.", "Sleduj to, iba ak toho náhle pribúda.")),
    (("et scan",), ("Possible port scanning", "Možné skenovanie portov"),
     ("A device appears to be probing services.", "Zariadenie zrejme skúša, aké služby sú dostupné."),
     ("Expected from your own scanning tools, suspicious otherwise.", "Od tvojich vlastných nástrojov je to očakávané, inak podozrivé."),
     ("Find out which device it is.", "Zisti, o aké zariadenie ide.")),
    (("et malware",), ("Possible malware communication", "Možná komunikácia škodlivého softvéru"),
     ("Traffic matched a known malware pattern.", "Prevádzka sa zhoduje so známym vzorom škodlivého softvéru."),
     ("Yes, check it. It can also be a false alarm.", "Áno, prever to. Môže ísť aj o falošný poplach."),
     ("Disconnect the device and check it.", "Odpoj zariadenie od siete a skontroluj ho.")),
    (('smuggling',), ('Web request that may hide a second one', 'Webová požiadavka, ktorá môže skrývať ďalšiu'),
     ('A web address contained characters used to slip a second request past a server.', 'Webová adresa obsahovala znaky, ktorými sa dá serveru podstrčiť druhá požiadavka.'),
     ('Check it. Cameras and smart devices often trigger it with unusual but harmless addresses.', 'Prever to. Kamery a inteligentné zariadenia to často spustia nezvyčajnou, ale neškodnou adresou.'),
     ('Look at the requested address below. If you do not know the source device, disconnect it.', 'Pozri sa na požadovanú adresu nižšie. Ak zdrojové zariadenie nepoznáš, odpoj ho.')),
    (('et exploit',), ('Possible attempt to use a security flaw', 'Možný pokus zneužiť bezpečnostnú chybu'),
     ('Traffic matched a known way of attacking a flaw.', 'Prevádzka sa zhoduje so známym spôsobom útoku na chybu.'),
     ('Yes, check it. A match does not mean the attack worked.', 'Áno, prever to. Zhoda neznamená, že útok uspel.'),
     ('Update the destination device and find out who the source is.', 'Aktualizuj cieľové zariadenie a zisti, kto je zdroj.')),
    (('et web_',), ('Suspicious web request', 'Podozrivá webová požiadavka'),
     ('A web request looked like an attack on a web service.', 'Webová požiadavka vyzerala ako útok na webovú službu.'),
     ('Check it, especially when it comes from outside your network.', 'Prever to, najmä ak prichádza zvonka tvojej siete.'),
     ('Keep the service updated and do not expose it to the internet without need.', 'Udržiavaj službu aktualizovanú a bez potreby ju nesprístupňuj z internetu.')),
    (('et phishing',), ('Possible fraudulent website', 'Možná podvodná stránka'),
     ('A device contacted something that looks like phishing.', 'Zariadenie kontaktovalo niečo, čo vyzerá ako phishing.'),
     ('Yes, if anyone typed a password or card number there.', 'Áno, ak tam niekto zadal heslo alebo číslo karty.'),
     ('Ask the user of the device and change any password entered there.', 'Opýtaj sa používateľa zariadenia a zmeň heslo, ktoré tam zadal.')),
    (('trojan',), ('Possible malware communication', 'Možná komunikácia škodlivého softvéru'),
     ('Traffic matched a known malware pattern.', 'Prevádzka sa zhoduje so známym vzorom škodlivého softvéru.'),
     ('Yes, check it. It can also be a false alarm.', 'Áno, prever to. Môže ísť aj o falošný poplach.'),
     ('Disconnect the device and check it.', 'Odpoj zariadenie od siete a skontroluj ho.')),
    (('coinminer',), ('Possible cryptocurrency mining', 'Možná ťažba kryptomien'),
     ('Traffic looked like mining of cryptocurrency.', 'Prevádzka vyzerala ako ťažba kryptomien.'),
     ('Yes, if nobody set this up on purpose.', 'Áno, ak to nikto nenastavil zámerne.'),
     ('Check which programs run on that device.', 'Skontroluj, aké programy na zariadení bežia.')),
    (('et adware',), ('Advertising or unwanted software', 'Reklamný alebo nechcený softvér'),
     ('A device behaved like it has adware or an unwanted program.', 'Zariadenie sa správalo, akoby malo reklamný alebo nechcený program.'),
     ('Usually not dangerous, but worth cleaning.', 'Zvyčajne nie je nebezpečné, ale oplatí sa to vyčistiť.'),
     ('Check recently installed apps.', 'Skontroluj naposledy nainštalované aplikácie.')),
    (('et dos',), ('Possible flood of traffic', 'Možné zahltenie siete'),
     ('A large or unusual burst of requests was seen.', 'Zaznamenal sa veľký alebo nezvyčajný nával požiadaviek.'),
     ('Check it if the network or a service is slow.', 'Prever to, ak je sieť alebo služba pomalá.'),
     ('Find the source device and restart or disconnect it.', 'Nájdi zdrojové zariadenie a reštartuj ho alebo odpoj.')),
    (('et drop',), ('Contact with an address on a blocklist', 'Kontakt s adresou zo zoznamu blokovaných'),
     ('One side of the connection is on a list of badly behaved addresses.', 'Jedna strana spojenia je na zozname problémových adries.'),
     ('From outside it is usually background noise. From your device outward, check it.', 'Zvonka dnu je to zvyčajne bežný šum. Ak sa pripája tvoje zariadenie von, prever to.'),
     ('Do not leave ports open to the internet without need.', 'Nenechávaj bez potreby otvorené porty do internetu.')),
    (('et ciarmy',), ('Contact with an address on a blocklist', 'Kontakt s adresou zo zoznamu blokovaných'),
     ('One side of the connection is on a list of badly behaved addresses.', 'Jedna strana spojenia je na zozname problémových adries.'),
     ('From outside it is usually background noise. From your device outward, check it.', 'Zvonka dnu je to zvyčajne bežný šum. Ak sa pripája tvoje zariadenie von, prever to.'),
     ('Do not leave ports open to the internet without need.', 'Nenechávaj bez potreby otvorené porty do internetu.')),
    (('et tor',), ('Tor network connection', 'Spojenie so sieťou Tor'),
     ('A connection involved the anonymous Tor network.', 'Spojenie súviselo s anonymnou sieťou Tor.'),
     ('Fine if someone uses Tor on purpose, otherwise check.', 'V poriadku, ak niekto používa Tor zámerne, inak prever.'),
     ('Find out which device it is.', 'Zisti, o aké zariadenie ide.')),
    (('et p2p',), ('File sharing traffic', 'Zdieľanie súborov (P2P)'),
     ('A device used a peer-to-peer file sharing protocol.', 'Zariadenie použilo protokol na zdieľanie súborov medzi počítačmi.'),
     ('Not an attack, but you may not want it in your network.', 'Nie je to útok, ale možno to vo svojej sieti nechceš.'),
     ('Check the programs on that device.', 'Skontroluj programy na tom zariadení.')),
    (('et remote_access',), ('Remote control software', 'Program na vzdialené ovládanie'),
     ('A tool for controlling a computer from afar was used.', 'Bol použitý nástroj na ovládanie počítača na diaľku.'),
     ('Fine if you use it, serious if you do not know about it.', 'V poriadku, ak ho používaš; vážne, ak o ňom nevieš.'),
     ('Remove it from devices where nobody needs it.', 'Odstráň ho zo zariadení, kde ho nikto nepotrebuje.')),
    (('et policy',), (None, None),
     ('Something matched a rule about use of the network, not about an attack.', 'Zhoda s pravidlom o používaní siete, nie o útoku.'),
     ('Often normal for updates, cloud services and apps.', 'Pri aktualizáciách, cloudových službách a aplikáciách je to často bežné.'),
     ('Check it only if the device should not do this.', 'Prever to, iba ak by to zariadenie nemalo robiť.')),
    (('et hunting',), (None, None),
     ('A broad rule noticed something worth a look.', 'Široké pravidlo si všimlo niečo, na čo sa oplatí pozrieť.'),
     ('By itself it is weak evidence.', 'Samo osebe je to slabý dôkaz.'),
     ('Check it only together with other alerts from the same device.', 'Zaoberaj sa tým spolu s ďalšími upozorneniami z toho istého zariadenia.')),
    (('gpl icmp',), ('Ping or network diagnostics', 'Ping alebo sieťová diagnostika'),
     ('A device sent a diagnostic network message.', 'Zariadenie poslalo diagnostickú sieťovú správu.'),
     ('Usually harmless.', 'Zvyčajne neškodné.'),
     ('Nothing, unless it comes in large amounts.', 'Nič, ak toho nie je veľmi veľa.')),
    (("et info",), (None, None),
     ("An informational rule matched.", "Zhoda s informačným pravidlom."),
     ("It is not by itself a sign of an attack.", "Samo osebe to neznamená útok."),
     ("Check it if the device should not behave this way.", "Prever to, ak sa tak zariadenie nemá správať.")),
)


def explain(signature):
    low = (signature or "").lower()
    for needles, title, what, worry, action in KNOWN:
        if all(n in low for n in needles):
            return title, what, worry, action
    return None


def level_of(severity, signature):
    """The level shown to people; the recorded one stays as it is. High severity is never lowered."""
    return 3 if severity == 2 and ROUTINE.match((signature or "").strip().lower()) else severity


def is_technical(severity, signature):
    """Remarks of the detection engine about packets, for example wrong checksums; not about what a device does."""
    return severity == 3 and (signature or "").upper().startswith("SURICATA ")


def is_lookup(signature):
    """True for rules about name lookups, which a DNS server at home repeats under its own address."""
    known = explain(signature)
    return bool(re.search(r"\bdns\b", " ".join((signature or "", (known[0][0] if known else "") or "")).lower()))


def forwarded(rows):
    """Match lookups that a DNS server at home passed on with the lookup that caused them.

    rows: (id, timestamp, rule, source, destination). Returns {id: row of the original lookup}.
    """
    incoming, times = {}, {}
    for row in rows:
        stamp = _stamp(row[1])
        if stamp and row[3] and row[4] and row[3] != row[4]:
            times[row[0]] = stamp.timestamp()
            incoming.setdefault((row[2], row[4]), []).append((times[row[0]], row))
    for found in incoming.values():
        found.sort(key=lambda item: item[0])
    parents = {}
    for row in rows:
        if row[0] not in times or not _at_home(row[3]):
            continue
        asked = incoming.get((row[2], row[3]), [])
        # The newest question that reached this server no later than it asked on.
        place = bisect.bisect_right(asked, times[row[0]], key=lambda item: item[0])
        for at, earlier in reversed(asked[max(0, place - 5):place]):
            if times[row[0]] - at <= FORWARD_WITHIN and earlier[3] != row[4] and earlier[0] != row[0] and _at_home(earlier[3]):
                parents[row[0]] = earlier
                break
    result = {}
    for start, parent in parents.items():
        seen = {start}
        while parent[0] in parents and parent[0] not in seen:
            seen.add(parent[0])
            parent = parents[parent[0]]
        if parent[0] not in seen:
            result[start] = parent
    return result


def _at_home(value):
    try:
        return not ipaddress.ip_address(value).is_global
    except ValueError:
        return False


def _holders(book, begins):
    """A function (address, time of an alert) -> who had the address then, and whether that changes in the list."""
    parts, last = {}, [None, 0]
    for ip in book.data:
        starts, holders = book.segments(ip)
        skip = max(0, bisect.bisect_right(starts, begins) - 1)  # nothing older can be in the list
        parts[ip] = starts[skip + 1:], holders[skip:]

    def holder(ip, when):
        found = parts.get(ip)
        if not found:
            return None
        if not found[0]:
            return found[1][0]
        if when != last[0]:
            stamp = _stamp(when)
            last[:] = when, stamp.timestamp() if stamp else 0
        return found[1][bisect.bisect_right(found[0], last[1])]

    return holder, any(starts for starts, _ in parts.values())


def _merge_forwarded(db, start, rows, holder):
    """Count passed-on lookups with the device that asked. Returns (rows, details by group, passed-on ids)."""
    lookups = sorted({r[5] for r in rows if type(r[5]) is int and is_lookup(r[4])})[:200]
    if not lookups:
        return rows, {}, set()
    single = db.execute(
        "SELECT rowid,timestamp,signature_id,substr(source_ip,1,64),substr(destination_ip,1,64),severity FROM alerts "
        "WHERE rowid>=? AND signature_id IN (" + ",".join("?" * len(lookups)) + ") ORDER BY rowid DESC LIMIT 20000",
        (start, *lookups)).fetchall()
    by_id = {r[0]: r for r in single}
    moved, passed = {}, {}
    children = forwarded(single)
    for child, parent in children.items():
        row = by_id[child]
        away, home = (tuple(r[2:6]) + (holder(r[3], r[1]), holder(r[4], r[1])) for r in (row, parent))
        moved[away] = moved.get(away, 0) + 1
        where = passed.setdefault(home, {})
        where[row[4]] = where.get(row[4], 0) + 1
    result = []
    for r in rows:
        key = (r[5], r[6], r[7], r[3], r[8], r[9])
        count = r[1] - moved.get(key, 0) + sum(passed.get(key, {}).values())
        # A server in the middle keeps nothing of its own; its lookups are counted with the device that asked.
        if count > 0:
            result.append((r[0], count) + tuple(r[2:]))
    return result, passed, set(children)


def _asked_names(db, start, holder, children):
    """Names devices asked for, by group: {group: {name: count}}. Passed-on questions repeat a name already counted."""
    try:
        rows = db.execute(
            "SELECT a.rowid,a.signature_id,substr(a.source_ip,1,64),substr(a.destination_ip,1,64),a.severity,a.timestamp,n.name "
            "FROM alert_names n CROSS JOIN alerts a ON a.rowid=n.alert WHERE n.alert>=? ORDER BY n.alert DESC LIMIT 50000", (start,)).fetchall()
    except sqlite3.OperationalError:  # recorded by an older version
        return {}
    result = {}
    for row, sid, source, destination, severity, stamp, name in rows:
        if row not in children:
            found = result.setdefault((sid, source, destination, severity, holder(source, stamp), holder(destination, stamp)), {})
            found[name] = found.get(name, 0) + 1
    return result


def read_hidden(root):
    try:
        value = json.loads((Path(root) / "status/hidden-alerts.json").read_text())
        return [r for r in value if isinstance(r, dict) and type(r.get("sid")) is int
                and (r.get("source") is None or isinstance(r.get("source"), str))][:MAX_HIDDEN]
    except (OSError, ValueError, TypeError):
        return []


def bind_hidden(root, ip, mac):
    """Entries made for an address, before its device was known, also follow that device."""
    rows = read_hidden(root)
    have = {(r["sid"], r.get("source")) for r in rows}
    for row in rows:
        if row.get("source") == ip and (row["sid"], mac) not in have:
            change_hidden(root, "hide", row["sid"], mac)


def change_hidden(root, action, sid, source):
    """Add or remove one hidden entry. source: hardware address, else an address nobody is known for, None for every device."""
    if action not in ("hide", "show") or type(sid) is not int or not 0 <= sid < 2**32:
        raise ValueError("invalid change")
    if source is not None and not 0 < len(source) <= 64:
        raise ValueError("invalid source")
    rows = [r for r in read_hidden(root) if (r["sid"], r.get("source")) != (sid, source)]
    if action == "hide":
        if len(rows) >= MAX_HIDDEN:
            raise ValueError("too many hidden entries")
        rows.append({"sid": sid, "source": source})
    path = Path(root) / "status/hidden-alerts.json"
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, temporary = tempfile.mkstemp(dir=path.parent, prefix=".hidden-")
    try:
        with os.fdopen(fd, "w") as stream:
            json.dump(rows, stream)
        os.replace(temporary, path)
    finally:
        if os.path.exists(temporary):
            os.unlink(temporary)


def severity_of(root, sid):
    """Most severe level recorded for a rule; None when the rule never matched."""
    path = Path(root) / "events/events.sqlite"
    if not path.is_file():
        return None
    try:
        db = sqlite3.connect(path.resolve().as_uri() + "?mode=ro", uri=True, timeout=2)
        try:
            db.execute("PRAGMA query_only=ON")
            return db.execute("SELECT min(severity) FROM alerts WHERE signature_id=?", (sid,)).fetchone()[0]
        finally:
            db.close()
    except (sqlite3.Error, OSError, OverflowError):
        return None


def _stamp(value):
    try:
        stamp = datetime.fromisoformat(value)
        return stamp if stamp.tzinfo else None
    except (TypeError, ValueError):
        return None


def _first_row(db, cutoff):
    """Binary search by insertion order, which follows event time closely enough."""
    low, high = db.execute("SELECT min(rowid),max(rowid) FROM alerts").fetchone()
    if low is None:
        return 0
    end = high + 1
    while low < end:
        middle = (low + end) // 2
        row = db.execute("SELECT rowid,timestamp FROM alerts WHERE rowid>=? ORDER BY rowid LIMIT 1", (middle,)).fetchone()
        stamp = _stamp(row[1]) if row else None
        if row and (stamp is None or stamp < cutoff):
            low = row[0] + 1
        else:
            end = middle
    return low


def subject_of(source, who):
    """What a decision about one device is remembered for."""
    return who if who and who != UNKNOWN else source


def query(root, view="important", search="", period="24h", now=None, window=WINDOW, resolve=None, people=None):
    path = Path(root) / "events/events.sqlite"
    if not path.is_file():
        return None
    hours = PERIODS[period]
    now = now or datetime.now(timezone.utc)
    try:
        db = sqlite3.connect(path.resolve().as_uri() + "?mode=ro", uri=True, timeout=0.5)
        try:
            db.execute("PRAGMA query_only=ON")
            start = 0 if hours is None else _first_row(db, now - timedelta(hours=hours))
            newest = db.execute("SELECT max(rowid) FROM alerts").fetchone()[0] or 0
            truncated = newest - window + 1 > max(start, 1)
            start = max(start, newest - window + 1)
            book = addresses["History"](root)
            holder, changing = _holders(book, 0 if hours is None else (now - timedelta(hours=hours)).timestamp())
            if changing:
                db.create_function("holder", 2, holder, deterministic=True)
            # With a single max() SQLite takes the other columns from that newest row.
            rows = db.execute(
                "SELECT max(rowid),count(*),timestamp,severity,substr(signature,1,512),signature_id,"
                "substr(source_ip,1,64),substr(destination_ip,1,64)" + (",holder(source_ip,timestamp) AS a,holder(destination_ip,timestamp) AS b" if changing else "")
                + " FROM alerts WHERE rowid>=? GROUP BY signature_id,source_ip,destination_ip,severity" + (",a,b" if changing else "")
                + " ORDER BY 1 DESC", (start,)).fetchall()
            if not changing:
                rows = [tuple(r) + (holder(r[6], r[2]), holder(r[7], r[2])) for r in rows]
            rows, passed, children = _merge_forwarded(db, start, rows, holder)
            asked = _asked_names(db, start, holder, children)
            try:
                requests = {tuple(r[:3]): r[3:] for r in db.execute(
                    "SELECT signature_id,source_ip,destination_ip,substr(host,1,100),substr(method,1,10),"
                    "substr(path,1,200),status,marks FROM alert_context LIMIT 5000")}
            except sqlite3.OperationalError:  # recorded by an older version
                requests = {}
        finally:
            db.close()
    except (sqlite3.Error, OSError, OverflowError):
        return None
    hidden = {(r["sid"], r.get("source")) for r in read_hidden(root)}
    counts = dict.fromkeys(VIEWS, 0)
    needle = search.strip().lower()
    try:  # a whole address means that one device, not every address starting the same way
        address = ipaddress.ip_address(needle)
    except ValueError:
        address = None
    found, described = [], set()
    device = search.strip().lower() if addresses["MAC"].match(needle) else None
    known_people = people() if people else {}

    def label(ip, who):
        """Name of the device behind an address at that time; None when only the address is certain."""
        if not ip or who == UNKNOWN:
            return None
        return (names_by_ip.get(ip) if who is None or who == book.current(ip) else None) or known_people.get(who)

    # Newest groups first, so the lookup budget goes to what is shown.
    names_by_ip = resolve([v for row in rows for v in (row[6], row[7])]) if resolve else {}
    for _, count, stamp, severity, signature, sid, source, destination, *who in rows:
        onward = passed.get((sid, source, destination, severity, *who), {})
        looked_up = asked.get((sid, source, destination, severity, *who), {})
        labels = label(source, who[0]), label(destination, who[1])
        severity = level_of(severity, signature)
        latest = (sid, source, destination) not in described  # the stored example belongs to the newest one
        described.add((sid, source, destination))
        if device:
            if device not in who:
                continue
        elif address:
            if str(address) not in (source, destination, *onward):
                continue
        elif needle:
            known = explain(signature)
            titles = " ".join(x for x in known[0] if x) if known else ""
            if needle not in " ".join(str(v) for v in (signature, titles, sid, source, destination, *looked_up,
                                                        *(x or "" for x in labels))).lower():
                continue
        scope = "all" if (sid, None) in hidden else "device" if (sid, subject_of(source, who[0])) in hidden else None
        if scope:
            names = ("hidden",)
        else:
            names = ("all",) + (("high",) if severity == 1 else ()) + (
                ("important",) if severity in (1, 2) else ("technical",) if is_technical(severity, signature) else ("low",))
        for name in names:
            counts[name] += count
        if view in names:
            found.append({"count": count, "timestamp": stamp, "severity": severity, "signature": signature,
                          "sid": sid, "source": source, "destination": destination, "scope": scope, "onward": onward,
                          "asked": sorted(looked_up.items(), key=lambda item: (-item[1], item[0])),
                          "who": tuple(who), "labels": labels,
                          "request": requests.get((sid, source or "", destination or "")) if latest else None})
    return {"groups": found[:SHOWN], "more": max(0, len(found) - SHOWN), "counts": counts, "truncated": truncated}


def parse_params(fields):
    """Validate the list filters from a parsed query string."""
    if set(fields) - {"av", "ap", "aq", "ao"} or any(len(v) != 1 for v in fields.values()):
        raise ValueError("invalid filters")
    view = fields.get("av", ["important"])[0]
    period = fields.get("ap", ["24h"])[0]
    search = fields.get("aq", [""])[0]
    if view not in VIEWS or period not in PERIODS or len(search) > 100:
        raise ValueError("invalid filters")
    opened = fields.get("ao", [""])[0]
    if not opened:
        return view, search, period
    sid, *ends = opened.split("|")
    if len(ends) != 2 or not (sid.isascii() and sid.isdigit() and len(sid) <= 10) or any(v and not _address(v) for v in ends):
        raise ValueError("invalid filters")
    return view, search, period, (int(sid), *ends)


def _address(value):
    try:
        return len(value) <= 64 and bool(ipaddress.ip_address(value))
    except ValueError:
        return False


def render(t, e, number, root, params=("important", "", "24h"), token="", resolve=None, nameable=None, notify=None, saved=False, test_form=None, people=None):
    view, search, period = params[:3]
    opened = params[3] if len(params) > 3 else None
    data = query(root, view, search, period, resolve=resolve, people=people)

    def link(**changes):
        values = {"av": view, "ap": period, "aq": search}
        values.update(changes)
        return "./?" + urlencode({k: v for k, v in values.items() if v}) + "#history"

    views = {"important": t("Important", "Dôležité"), "high": t("High", "Vysoká"), "low": t("Low", "Nízka"),
             "technical": t("Technical", "Technické"),
             "all": t("All", "Všetky"), "hidden": t("Hidden", "Skryté")}
    periods = {"1h": t("Last hour", "Posledná hodina"), "24h": t("Last 24 h", "Posledných 24 h"),
               "7d": t("Last 7 days", "Posledných 7 dní"), "all": t("Everything", "Všetko")}

    def options(values, selected):
        return "".join('<option value="' + k + '"' + (" selected" if k == selected else "") + ">" + e(v) + "</option>"
                       for k, v in values.items())

    out = ""
    if token and notify is not None:
        out += ('<form class="filters schedule" method="post" action="./alert-notify"><input type="hidden" name="alert_token" value="'
                + e(token) + '"><label>' + t("Tell me about a high severity alert", "Upozorniť ma na závažný incident")
                + ' <select name="on">' + "".join(
                    '<option value="' + v + '"' + (" selected" if (v == "1") == notify else "") + ">" + label + "</option>"
                    for v, label in (("0", t("Off", "Vypnuté")), ("1", t("On", "Zapnuté"))))
                + '</select></label><button type="submit">' + t("Save", "Uložiť") + "</button></form>")
        if isinstance(saved, str):  # a finished sentence from the page
            out += saved
        elif saved:
            out += ('<p role="status" class="done">✓ ' + t("Saved at ", "Uložené o ") + dates["clock"](datetime.now().timestamp(), t("en", "sk") == "sk") + ". "
                    + (t("High severity alerts will be announced.", "Na závažné incidenty ťa upozorním.") if notify
                       else t("Notifications are off.", "Upozorňovanie je vypnuté.")) + "</p>")
        out += test_form(t, e, token, "history") if test_form else ""
    out += ('<form class="filters" method="get" action="./#history">'
           '<input type="search" name="aq" maxlength="100" value="' + e(search) + '" aria-label="' + t("Search", "Hľadať")
           + '" placeholder="' + t("Search device, IP or alert…", "Hľadať zariadenie, IP alebo upozornenie…") + '">'
           '<select name="av" aria-label="' + t("View", "Zobrazenie") + '">' + options(views, view) + "</select>"
           '<select name="ap" aria-label="' + t("Period", "Obdobie") + '">' + options(periods, period) + "</select>"
           "<button type=\"submit\">" + t("Filter", "Filtrovať") + "</button></form>")
    if data is None:
        return out + '<p>' + t("History unavailable", "História nedostupná") + "</p>"
    before_card, card = len(out), ""
    out += '<p class="chips">' + "".join(
        '<a href="' + e(link(av=name)) + '"' + (' class="on" aria-current="true"' if name == view else "") + ">"
        + e(views[name]) + " (" + number(data["counts"][name]) + ")</a>" for name in VIEWS) + "</p>"
    if search:
        out += '<p><a href="' + e(link(aq="")) + '">' + t("Clear search", "Zrušiť hľadanie") + "</a></p>"
    if view == "technical":
        out += ('<p class="muted">' + t("Remarks of the detection engine about damaged or unusual packets. They are usually harmless and do not say what a device does.",
                                       "Poznámky detekčného programu o poškodených alebo nezvyčajných paketoch. Zvyčajne sú neškodné a nehovoria, čo zariadenie robí.") + "</p>")
    if not data["groups"]:
        if view == "important" and not search:
            out += '<p>' + t("No important alerts in this period.", "V tomto období nie sú žiadne dôležité upozornenia.") + "</p>"
        else:
            out += '<p>' + t("Nothing matches.", "Nič nezodpovedá filtru.") + "</p>"
    levels = {1: ("high", t("High", "Vysoká")), 2: ("medium", t("Medium", "Stredná"))}
    pick = 1 if t("en", "sk") == "sk" else 0
    form_used = False
    for index, group in enumerate(data["groups"]):
        level, label = levels.get(group["severity"], ("low", t("Low", "Nízka")))
        known = explain(group["signature"])
        title = (known[0][pick] if known else None) or group["signature"] or "—"
        stamp = _stamp(group["timestamp"])
        when = dates["day_time"](group["timestamp"], bool(pick), True)
        source, destination = group["source"], group["destination"]

        # (address, who had it then, name) of both ends
        ends = tuple(zip((source, destination), group["who"], group["labels"]))

        def device(end):
            return end[2] or end[0] or "—"

        def ip(end):
            if not end[0]:
                return "—"
            text = end[2] + " (" + end[0] + ")" if end[2] else end[0]
            return '<a href="' + e(link(aq=subject_of(end[0], end[1]))) + '">' + e(text) + "</a>"

        body = ""
        if known:
            body += '<div class="explain">' + "".join(
                "<div><b>" + head + "</b><p>" + e(text[pick]) + "</p></div>" for head, text in zip(
                    (t("What happened", "Čo sa stalo"), t("Should I worry?", "Mám sa báť?"), t("What to do", "Čo urobiť")),
                    known[1:])) + "</div>"
        else:
            body += '<p class="muted">' + t("No plain-language explanation for this rule yet.",
                                             "Pre toto pravidlo zatiaľ nemáme vysvetlenie.") + "</p>"
        if group["request"]:
            host, method, path, status, marks = group["request"]
            reasons = {"newline": t("It contains an encoded line break, which is what smuggling rules react to.",
                                    "Obsahuje zakódovaný znak nového riadku, na čo reagujú pravidlá o podstrčení požiadavky."),
                       "traversal": t("It tries to step out of a folder (../).", "Skúša vystúpiť z priečinka (../).")}
            body += ('<p class="request"><b>' + t("Requested address", "Požadovaná adresa") + "</b><br><code>"
                     + e(" ".join(x for x in (method, (host or "") + (path or "")) if x)) + "</code>"
                     + (" · " + t("answer", "odpoveď") + " " + e(status) if status else "") + "<br>"
                     + "".join(e(reasons[m]) + "<br>" for m in (marks or "").split(",") if m in reasons)
                     + '<span class="muted">' + t("Latest example. Passwords and tokens are not stored.",
                                                  "Posledný príklad. Heslá a tokeny sa neukladajú.") + "</span></p>")
        if group["asked"]:
            listed, rest = group["asked"][:NAMES_SHOWN], group["asked"][NAMES_SHOWN:]
            body += ('<p class="request"><b>' + (t("Name it asked for", "Hľadaný názov") if len(group["asked"]) == 1 else t("Names it asked for", "Hľadané názvy"))
                     + "</b><br>" + "<br>".join("<code>" + e(name) + "</code> · " + number(count) + "×" for name, count in listed)
                     + ("<br>" + t("Other names: ", "Ďalšie názvy: ") + number(len(rest)) if rest else "") + "</p>")
        elif is_lookup(group["signature"]):
            body += ('<p class="muted">' + t("The full name was not recorded with this alert.",
                                             "Celý názov pri tomto incidente nie je zaznamenaný.") + "</p>")
        if group["onward"]:
            total = sum(group["onward"].values())
            body += ("<p>" + e(device(ends[1])) + " " + t("looks up addresses for your network (DNS) and passed the question on to: ", "vyhľadáva adresy pre tvoju sieť (DNS) a otázku poslal ďalej na: ")
                     + e(", ".join(sorted(group["onward"]))) + '.<br><span class="muted">'
                     + t("Records: ", "Záznamy: ") + number(group["count"]) + " = " + number(group["count"] - total)
                     + t(" from this device + ", " od tohto zariadenia + ") + number(total) + t(" passed on", " preposlaných") + ".</span></p>")
        body += ("<p>" + t("Source", "Zdroj") + ": " + ip(ends[0]) + " · " + t("Destination", "Cieľ") + ": " + ip(ends[1])
                 + "<br><span class=\"muted\">" + e(group["signature"]) + " · SID " + e(group["sid"]) + "</span></p>")
        lost = [address for address, who, _ in ends if who == UNKNOWN]
        if lost:
            body += ('<p class="muted">' + t("It is not known which device had this address at that time: ",
                                             "Nevedno, ktoré zariadenie malo vtedy túto adresu: ") + e(", ".join(dict.fromkeys(lost))) + "</p>")
        sid = group["sid"]
        subject = subject_of(source, ends[0][1])
        this_one = (t("Hide the old records of this address", "Skryť staré záznamy tejto adresy") if ends[0][1] == UNKNOWN
                    else t("Hide for this device", "Skryť pre toto zariadenie"))
        if token and type(sid) is int:
            form_used = True

            def button(name, value, text):
                return '<button type="submit" form="alert-form" name="' + name + '" value="' + e(value) + '">' + text + "</button> "

            if view == "hidden":
                key = str(sid) + "|" + (subject if group["scope"] == "device" and subject else "")
                body += button("show", key, t("Show again", "Zobraziť znova"))
            else:
                if group["severity"] == 1:
                    # High severity: one device at a time and only after a deliberate tick.
                    if source:
                        key = str(sid) + "|" + subject
                        body += ('<label><input type="checkbox" form="alert-form" name="confirm" value="' + e(key) + '"> '
                                 + t("I checked this and want to hide it", "Preverené, chcem to skryť") + "</label>"
                                 + button("hide", key, this_one))
                else:
                    if source:
                        body += button("hide", str(sid) + "|" + subject, this_one)
                    body += button("hide", str(sid) + "|", t("Hide for all devices", "Skryť pre všetky"))
        if token and nameable:
            for address, who, called in dict.fromkeys(ends):
                if address and nameable(address) == address and who != UNKNOWN:
                    body += ('<form class="rename" method="post" action="./names">'
                             '<input type="hidden" name="alert_token" value="' + e(token) + '">'
                             '<input type="hidden" name="av" value="' + e(view) + '"><input type="hidden" name="ap" value="' + e(period) + '">'
                             '<input type="hidden" name="aq" value="' + e(search) + '"><input type="hidden" name="ip" value="' + e(subject_of(address, who)) + '">'
                             '<input type="text" name="label" maxlength="40" value="' + e(called or "") + '" placeholder="'
                             + t("Name for ", "Názov pre ") + e(address) + '" aria-label="' + t("Name for ", "Názov pre ") + e(address) + '">'
                             '<button type="submit">' + t("Save name", "Uložiť názov") + "</button></form>")
        if opened == (sid, source or "", destination or ""):
            address, holder = next(((v, who) for v, who, _ in ends if v and who != UNKNOWN and nameable and nameable(v) == v), ("", None))
            card = ('<div class="result" role="status"><b>' + e(title) + "</b> <span class=\"muted\">" + e(when) + " · " + number(group["count"]) + "×</span>"
                    + body + "<p>" + ('<a href="' + e("./?" + urlencode({"dv": "all", "do": holder} if holder else {"dv": "all", "dq": address}) + "#devices") + '">'
                                      + t("Show the device", "Zobraziť zariadenie") + "</a> · " if address else "")
                    + '<a href="' + e(link()) + '">' + t("Close", "Zavrieť") + "</a></p></div>")
        hint = ""
        if group["asked"]:
            more = len(group["asked"]) - 1
            hint = '<br><small class="muted">' + e(group["asked"][0][0]) + (" +" + number(more) if more else "") + "</small>"
        # A popover closes on a click anywhere outside it or with Esc, without scripts.
        target = "alert-" + str(index)
        out += ('<button type="button" class="alert ' + level + '" popovertarget="' + target + '"><span class="when">' + e(when)
                + '</span><span class="level">● ' + label + '</span><span class="title">' + e(title) + hint + '</span><span class="who">'
                + e(device(ends[0])) + " → " + e(device(ends[1])) + '</span><b class="count">' + number(group["count"]) + "×</b></button>"
                + '<div class="detail" id="' + target + '" popover><div class="head"><strong>' + e(title) + '</strong>'
                + '<button type="button" popovertarget="' + target + '" popovertargetaction="hide" aria-label="' + t("Close", "Zavrieť")
                + '">✕</button></div>' + body + "</div>")
    if opened and not card:
        card = '<p role="status">' + t("This alert is no longer in this list. It may be hidden or older.",
                                       "Tento incident už v tomto zozname nie je. Môže byť skrytý alebo starší.") + "</p>"
    out = out[:before_card] + card + out[before_card:]
    if form_used:
        out += ('<form id="alert-form" method="post" action="./alerts">'
                '<input type="hidden" name="alert_token" value="' + e(token) + '">'
                '<input type="hidden" name="av" value="' + e(view) + '"><input type="hidden" name="ap" value="' + e(period) + '">'
                '<input type="hidden" name="aq" value="' + e(search) + '"></form>')
    if data["more"]:
        out += '<p class="muted">' + t("More groups not shown: ", "Ďalšie nezobrazené skupiny: ") + number(data["more"]) + "</p>"
    if data["truncated"]:
        out += '<p class="muted">' + t("Only the newest 200,000 alerts were searched.",
                                        "Prehľadaných je iba najnovších 200 000 incidentov.") + "</p>"
    if view == "hidden":
        out += '<p class="muted">' + t("Hidden alerts are still recorded.", "Skryté upozornenia sa naďalej zaznamenávajú.") + "</p>"
    return out
