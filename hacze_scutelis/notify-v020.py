"""Tells Home Assistant about new high severity alerts. Reads alerts read-only."""
import ipaddress
import json
import os
import re
import runpy
import sqlite3
import time
from pathlib import Path

HERE = Path(__file__)
view = runpy.run_path(str(HERE.with_name("alert-view-v017.py")))
dates = runpy.run_path(str(HERE.with_name("dates-v020.py")))
REPEAT_AFTER = 24 * 3600
MAX_LISTED = 10
MAX_REMEMBERED = 1000
WINDOW = 200000


def path_of(root):
    return Path(root) / "status/alert-notify.json"


def read(root):
    try:
        value = json.loads(path_of(root).read_text())
        if isinstance(value, dict) and isinstance(value.get("sent", {}), dict):
            return value
    except (OSError, ValueError):
        pass
    return {}


def _store(root, value):
    path = path_of(root)
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = path.with_suffix(".tmp")
    temporary.write_text(json.dumps(value))
    os.replace(temporary, path)


def _database(root):
    path = Path(root) / "events/events.sqlite"
    if not path.is_file():
        return None
    db = sqlite3.connect(path.resolve().as_uri() + "?mode=ro", uri=True, timeout=1)
    db.execute("PRAGMA query_only=ON")
    return db


def _newest(root):
    try:
        db = _database(root)
        if db is None:
            return 0
        try:
            return db.execute("SELECT max(rowid) FROM alerts").fetchone()[0] or 0
        finally:
            db.close()
    except (sqlite3.Error, OSError):
        return None


def enable(root, on, language):
    """Switching on starts from now; older alerts are never announced."""
    _store(root, {"on": bool(on), "language": "sk" if language == "sk" else "en",
                  "last": _newest(root) if on else None, "sent": {}})


def check(root, announce, names=None, now=None, link=None, people=None):
    """Announce what arrived since the last call. Returns the number of announced groups.

    link turns a place in the app into its address in Home Assistant, or None when that is not known."""
    state = read(root)
    if not state.get("on"):
        return 0
    now = int(now or time.time())
    try:
        db = _database(root)
        if db is None:
            return 0
        try:
            top = db.execute("SELECT max(rowid) FROM alerts").fetchone()[0] or 0
            last = state.get("last")
            if type(last) is not int or last > top:  # unknown start or a new database
                last = top
            rows = db.execute(
                "SELECT rowid,substr(signature,1,300),signature_id,substr(source_ip,1,64),substr(destination_ip,1,64),timestamp "
                "FROM alerts WHERE rowid>? AND severity=1 ORDER BY rowid LIMIT 1000", (max(last, top - WINDOW),)).fetchall()
            before = db.execute(  # the question may have been stored just before the previous check
                "SELECT rowid,substr(signature,1,300),signature_id,substr(source_ip,1,64),substr(destination_ip,1,64),timestamp "
                "FROM alerts WHERE rowid>? AND rowid<=? AND severity=1", (last - 1000, last)).fetchall() if rows else []
            try:
                asked = dict(db.execute("SELECT alert,name FROM alert_names WHERE alert>=? AND alert<=?", (rows[0][0], rows[-1][0]))) if rows else {}
            except sqlite3.OperationalError:  # recorded by an older version
                asked = {}
        finally:
            db.close()
    except (sqlite3.Error, OSError):
        return 0
    state["last"] = rows[-1][0] if len(rows) == 1000 else top
    sent = {k: v for k, v in state.get("sent", {}).items() if type(v) is int and now - v < REPEAT_AFTER}
    hidden = {(r["sid"], r.get("source")) for r in view["read_hidden"](root)}
    passed_on = view["forwarded"]([(r[0], r[5], r[2], r[3], r[4]) for r in before + rows if view["is_lookup"](r[1])])
    book = view["addresses"]["History"](root)
    fresh = {}
    for row, signature, sid, source, destination, stamp in rows:
        if row in passed_on:  # announced as the device that asked, not as the DNS server repeating it
            continue
        moment = view["_stamp"](stamp)
        moment = moment.timestamp() if moment else now
        who = book.who(source, moment), book.who(destination, moment)
        subject = view["subject_of"](source, who[0])
        key = "%s|%s|%s" % (sid, subject, destination)
        if key in sent or (sid, None) in hidden or (sid, subject) in hidden:
            continue
        fresh[key] = (signature, sid, source, destination, stamp, who, asked.get(row))
    for key in fresh:
        sent[key] = now
    state["sent"] = dict(sorted(sent.items(), key=lambda item: item[1])[-MAX_REMEMBERED:])
    _store(root, state)
    if not fresh:
        return 0
    slovak = state.get("language") == "sk"

    def plain(value):  # the message is rendered as Markdown
        return re.sub(r"[\[\]()<>`*_#|!\\]", " ", str(value or "")).strip()

    known = names([ip for item in fresh.values() for ip in item[2:4]]) if names else {}
    others = people() if people else {}

    def device(ip, who):
        name = None if who == view["UNKNOWN"] else (known.get(ip) if who is None or who == book.current(ip) else None) or others.get(who)
        return plain(name) + " " + ip if name else str(ip or "—")

    def place(sid, source, destination):
        parts = []
        for value in (source, destination):
            try:
                parts.append(str(ipaddress.ip_address(value)) if value else "-")
            except ValueError:
                return None
        return link("/alert/%d/%s/%s" % (sid, *parts)) if link and type(sid) is int and "%" not in "".join(parts) else None

    lines, events, linked = [], [], False
    for signature, sid, source, destination, stamp, who, name in fresh.values():
        explained = view["explain"](signature)
        title = (explained[0][1 if slovak else 0] if explained else None) or plain(signature)
        url = place(sid, source, destination)
        linked = linked or bool(url)
        lines.append("- " + dates["day_time"](stamp, slovak, True) + " · " + ("[**" + title + "**](" + url + ")" if url else "**" + title + "**")
                     + (" · `" + re.sub(r"[^\w.…-]", " ", name) + "`" if name else "") + " · "  # as code, so it never becomes a link
                     + device(source, who[0]) + " → " + device(destination, who[1]))
        events.append({"signature": plain(signature), "signature_id": sid, "source": source, "destination": destination,
                       **({"name": name} if name else {}), **({"url": url} if url else {})})
    if len(lines) > MAX_LISTED:
        lines = lines[:MAX_LISTED] + ["- … +" + str(len(fresh) - MAX_LISTED)]
    message = (("Závažný incident v tvojej sieti:" if slovak else "High severity alert in your network:")
               + "\n\n" + "\n".join(lines) + "\n\n" + (("Klikni na incident a rozhodni, či je v poriadku." if slovak else "Select an alert to decide whether it is fine.")
                                         if linked else "HACZE SCUTELIS → " + ("Incidenty" if slovak else "Alerts")))
    announce(message, events[:MAX_LISTED])
    return len(fresh)
