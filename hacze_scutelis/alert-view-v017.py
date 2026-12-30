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

WINDOW = 200000
SHOWN = 100
MAX_HIDDEN = 200
FORWARD_WITHIN = 3  # seconds between a question and the DNS server passing it on
VIEWS = ("important", "high", "low", "all", "hidden")
PERIODS = {"1h": 1, "24h": 24, "7d": 168, "all": None}

# (needles that must all occur in the lowercased signature, title, what, worry, action)
# Each text is (English, Slovak). Order matters: the first match wins.
KNOWN = (
    (("passwd", "cleartext"), ("Password sent without encryption", "Heslo poslané bez šifrovania"),
     ("A device sent a password in readable form.", "Zariadenie poslalo heslo v čitateľnej podobe."),
     ("Anyone listening on your network could read it.", "Kto odpočúva tvoju sieť, môže ho prečítať."),
     ("Turn on HTTPS in that service, then change the password.", "Zapni v tej službe HTTPS a potom zmeň heslo.")),
    (("xiaomi", "leakage"), ("Possible Xiaomi data sharing (DNS)", "Možné odosielanie údajov Xiaomi (DNS)"),
     ("A name lookup matched a domain linked to Xiaomi data collection.", "Dopyt na meno sa zhoduje s doménou spájanou so zberom údajov Xiaomi."),
     ("It is informational. It does not prove that data left your network.", "Je to informácia. Nedokazuje, že údaje opustili tvoju sieť."),
     ("If you do not want this, block the domain in your DNS filter.", "Ak to nechceš, zablokuj doménu vo svojom DNS filtri.")),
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


def _merge_forwarded(db, start, rows):
    """Count passed-on lookups with the device that asked. Returns (rows, details by group)."""
    lookups = sorted({r[5] for r in rows if type(r[5]) is int and is_lookup(r[4])})[:200]
    if not lookups:
        return rows, {}
    single = db.execute(
        "SELECT rowid,timestamp,signature_id,substr(source_ip,1,64),substr(destination_ip,1,64),severity FROM alerts "
        "WHERE rowid>=? AND signature_id IN (" + ",".join("?" * len(lookups)) + ") ORDER BY rowid DESC LIMIT 20000",
        (start, *lookups)).fetchall()
    by_id = {r[0]: r for r in single}
    moved, passed = {}, {}
    for child, parent in forwarded(single).items():
        row = by_id[child]
        away, home = (row[2], row[3], row[4], row[5]), (parent[2], parent[3], parent[4], parent[5])
        moved[away] = moved.get(away, 0) + 1
        where = passed.setdefault(home, {})
        where[row[4]] = where.get(row[4], 0) + 1
    result = []
    for r in rows:
        key = (r[5], r[6], r[7], r[3])
        count = r[1] - moved.get(key, 0) + sum(passed.get(key, {}).values())
        # A server in the middle keeps nothing of its own; its lookups are counted with the device that asked.
        if count > 0:
            result.append((r[0], count) + tuple(r[2:]))
    return result, passed


def read_hidden(root):
    try:
        value = json.loads((Path(root) / "status/hidden-alerts.json").read_text())
        return [r for r in value if isinstance(r, dict) and type(r.get("sid")) is int
                and (r.get("source") is None or isinstance(r.get("source"), str))][:MAX_HIDDEN]
    except (OSError, ValueError, TypeError):
        return []


def change_hidden(root, action, sid, source):
    """Add or remove one hidden entry. source None means every device."""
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


def query(root, view="important", search="", period="24h", now=None, window=WINDOW, resolve=None):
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
            # With a single max() SQLite takes the other columns from that newest row.
            rows = db.execute(
                "SELECT max(rowid),count(*),timestamp,severity,substr(signature,1,512),signature_id,"
                "substr(source_ip,1,64),substr(destination_ip,1,64) FROM alerts WHERE rowid>=? "
                "GROUP BY signature_id,source_ip,destination_ip,severity ORDER BY 1 DESC", (start,)).fetchall()
            rows, passed = _merge_forwarded(db, start, rows)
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
    found = []
    # Newest groups first, so the lookup budget goes to what is shown.
    names_by_ip = resolve([v for row in rows for v in (row[6], row[7])]) if resolve else {}
    for _, count, stamp, severity, signature, sid, source, destination in rows:
        onward = passed.get((sid, source, destination, severity), {})
        if address:
            if str(address) not in (source, destination, *onward):
                continue
        elif needle:
            known = explain(signature)
            titles = " ".join(x for x in known[0] if x) if known else ""
            if needle not in " ".join(str(v) for v in (signature, titles, sid, source, destination,
                                                        names_by_ip.get(source), names_by_ip.get(destination))).lower():
                continue
        scope = "all" if (sid, None) in hidden else "device" if (sid, source) in hidden else None
        if scope:
            names = ("hidden",)
        else:
            names = ("all",) + (("high",) if severity == 1 else ()) + (("important",) if severity in (1, 2) else ("low",))
        for name in names:
            counts[name] += count
        if view in names:
            found.append({"count": count, "timestamp": stamp, "severity": severity, "signature": signature,
                          "sid": sid, "source": source, "destination": destination, "scope": scope, "onward": onward,
                          "request": requests.get((sid, source or "", destination or ""))})
    return {"groups": found[:SHOWN], "more": max(0, len(found) - SHOWN), "counts": counts, "truncated": truncated,
            "names": names_by_ip}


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


def render(t, e, number, root, params=("important", "", "24h"), token="", resolve=None, nameable=None, notify=None, saved=False, test_form=None):
    view, search, period = params[:3]
    opened = params[3] if len(params) > 3 else None
    data = query(root, view, search, period, resolve=resolve)

    def link(**changes):
        values = {"av": view, "ap": period, "aq": search}
        values.update(changes)
        return "./?" + urlencode({k: v for k, v in values.items() if v}) + "#history"

    views = {"important": t("Important", "Dôležité"), "high": t("High", "Vysoká"), "low": t("Low", "Nízka"),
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

        names_by_ip = data["names"]

        def device(value):
            return names_by_ip.get(value) or value or "—"

        def ip(value):
            if not value:
                return "—"
            text = names_by_ip[value] + " (" + value + ")" if value in names_by_ip else value
            return '<a href="' + e(link(aq=value)) + '">' + e(text) + "</a>"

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
        if group["onward"]:
            total = sum(group["onward"].values())
            body += ("<p>" + e(device(destination)) + " " + t("is your DNS server and passed the question on to: ", "je tvoj DNS server a otázku poslal ďalej na: ")
                     + e(", ".join(sorted(group["onward"]))) + '.<br><span class="muted">'
                     + t("Records: ", "Záznamy: ") + number(group["count"]) + " = " + number(group["count"] - total)
                     + t(" from this device + ", " od tohto zariadenia + ") + number(total) + t(" passed on", " preposlaných") + ".</span></p>")
        body += ("<p>" + t("Source", "Zdroj") + ": " + ip(source) + " · " + t("Destination", "Cieľ") + ": " + ip(destination)
                 + "<br><span class=\"muted\">" + e(group["signature"]) + " · SID " + e(group["sid"]) + "</span></p>")
        sid = group["sid"]
        if token and type(sid) is int:
            form_used = True

            def button(name, value, text):
                return '<button type="submit" form="alert-form" name="' + name + '" value="' + e(value) + '">' + text + "</button> "

            if view == "hidden":
                key = str(sid) + "|" + (source if group["scope"] == "device" and source else "")
                body += button("show", key, t("Show again", "Zobraziť znova"))
            else:
                if group["severity"] == 1:
                    # High severity: one device at a time and only after a deliberate tick.
                    if source:
                        key = str(sid) + "|" + source
                        body += ('<label><input type="checkbox" form="alert-form" name="confirm" value="' + e(key) + '"> '
                                 + t("I checked this and want to hide it", "Preverené, chcem to skryť") + "</label>"
                                 + button("hide", key, t("Hide for this device", "Skryť pre toto zariadenie")))
                else:
                    if source:
                        body += button("hide", str(sid) + "|" + source, t("Hide for this device", "Skryť pre toto zariadenie"))
                    body += button("hide", str(sid) + "|", t("Hide for all devices", "Skryť pre všetky"))
        if token and nameable:
            for address in dict.fromkeys((source, destination)):
                if address and nameable(address) == address:
                    body += ('<form class="rename" method="post" action="./names">'
                             '<input type="hidden" name="alert_token" value="' + e(token) + '">'
                             '<input type="hidden" name="av" value="' + e(view) + '"><input type="hidden" name="ap" value="' + e(period) + '">'
                             '<input type="hidden" name="aq" value="' + e(search) + '"><input type="hidden" name="ip" value="' + e(address) + '">'
                             '<input type="text" name="label" maxlength="40" value="' + e(names_by_ip.get(address, "")) + '" placeholder="'
                             + t("Name for ", "Názov pre ") + e(address) + '" aria-label="' + t("Name for ", "Názov pre ") + e(address) + '">'
                             '<button type="submit">' + t("Save name", "Uložiť názov") + "</button></form>")
        if opened == (sid, source or "", destination or ""):
            address = next((v for v in (source, destination) if v and nameable and nameable(v) == v), "")
            card = ('<div class="result" role="status"><b>' + e(title) + "</b> <span class=\"muted\">" + e(when) + " · " + number(group["count"]) + "×</span>"
                    + body + "<p>" + ('<a href="' + e("./?" + urlencode({"dv": "all", "dq": address}) + "#devices") + '">'
                                      + t("Show the device", "Zobraziť zariadenie") + "</a> · " if address else "")
                    + '<a href="' + e(link()) + '">' + t("Close", "Zavrieť") + "</a></p></div>")
        # A popover closes on a click anywhere outside it or with Esc, without scripts.
        target = "alert-" + str(index)
        out += ('<button type="button" class="alert ' + level + '" popovertarget="' + target + '"><span class="when">' + e(when)
                + '</span><span class="level">● ' + label + '</span><span class="title">' + e(title) + '</span><span class="who">'
                + e(device(source)) + " → " + e(device(destination)) + '</span><b class="count">' + number(group["count"]) + "×</b></button>"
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
