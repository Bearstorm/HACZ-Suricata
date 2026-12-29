"""Filtered, grouped alert list. Reads alerts read-only; hiding only changes what is shown."""
import ipaddress
import json
import os
import sqlite3
import tempfile
from datetime import datetime, timedelta, timezone
from pathlib import Path
from urllib.parse import urlencode

WINDOW = 200000
SHOWN = 100
MAX_HIDDEN = 200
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
        if address:
            if str(address) not in (source, destination):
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
                          "sid": sid, "source": source, "destination": destination, "scope": scope})
    return {"groups": found[:SHOWN], "more": max(0, len(found) - SHOWN), "counts": counts, "truncated": truncated,
            "names": names_by_ip}


def parse_params(fields):
    """Validate the list filters from a parsed query string."""
    if set(fields) - {"av", "ap", "aq"} or any(len(v) != 1 for v in fields.values()):
        raise ValueError("invalid filters")
    view = fields.get("av", ["important"])[0]
    period = fields.get("ap", ["24h"])[0]
    search = fields.get("aq", [""])[0]
    if view not in VIEWS or period not in PERIODS or len(search) > 100:
        raise ValueError("invalid filters")
    return view, search, period


def render(t, e, number, root, params=("important", "", "24h"), token="", resolve=None, nameable=None):
    view, search, period = params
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

    out = ('<form class="filters" method="get" action="./#history">'
           '<input type="search" name="aq" maxlength="100" value="' + e(search) + '" aria-label="' + t("Search", "Hľadať")
           + '" placeholder="' + t("Search device, IP or alert…", "Hľadať zariadenie, IP alebo upozornenie…") + '">'
           '<select name="av" aria-label="' + t("View", "Zobrazenie") + '">' + options(views, view) + "</select>"
           '<select name="ap" aria-label="' + t("Period", "Obdobie") + '">' + options(periods, period) + "</select>"
           "<button type=\"submit\">" + t("Filter", "Filtrovať") + "</button></form>")
    if data is None:
        return out + '<p>' + t("History unavailable", "História nedostupná") + "</p>"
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
        when = stamp.strftime("%d.%m. %H:%M") if stamp else str(group["timestamp"] or "—")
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
        # A popover closes on a click anywhere outside it or with Esc, without scripts.
        target = "alert-" + str(index)
        out += ('<button type="button" class="alert ' + level + '" popovertarget="' + target + '"><span class="when">' + e(when)
                + '</span><span class="level">● ' + label + '</span><span class="title">' + e(title) + '</span><span class="who">'
                + e(device(source)) + " → " + e(device(destination)) + '</span><b class="count">' + number(group["count"]) + "×</b></button>"
                + '<div class="detail" id="' + target + '" popover><div class="head"><strong>' + e(title) + '</strong>'
                + '<button type="button" popovertarget="' + target + '" popovertargetaction="hide" aria-label="' + t("Close", "Zavrieť")
                + '">✕</button></div>' + body + "</div>")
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
