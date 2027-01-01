import hashlib
import json
import os
import re
import runpy
import sqlite3
import time
from pathlib import Path

visibility = runpy.run_path(str(Path(__file__).with_name("visibility-v022.py")))

MAX_CONTEXT = 5000
MAX_NAMES = 50000
# A path segment after one of these is usually a secret.
SECRET_AFTER = ("webhook", "token", "key", "apikey", "password", "passwd", "secret", "reset", "auth", "session", "share", "invite")


def web_request(http):
    """Host and path of a web request, without anything that can hold a password or token."""
    def clean(value, limit):
        return "".join(c for c in value if c.isprintable())[:limit] if isinstance(value, str) else ""

    if not isinstance(http, dict):
        return None
    raw = http.get("url") if isinstance(http.get("url"), str) else ""
    low = raw.lower()
    marks = [name for name, found in (("newline", any(x in low for x in ("%0d", "%0a", "\r", "\n"))),
                                      ("traversal", any(x in low for x in ("../", "..%2f", "%2e%2e")))) if found]
    path = re.split(r"[?#]", raw, maxsplit=1)[0]
    if "://" in path:
        path = "/" + path.split("://", 1)[1].partition("/")[2]
    parts, previous = [], ""
    for part in path.split("/"):
        secret = part and (len(part) > 24 or any(c in part for c in "=;@&") or previous.lower() in SECRET_AFTER)
        parts.append("…" if secret else part)
        previous = part
    path = clean("/".join(parts), 160) + ("?…" if "?" in raw else "")
    host = clean(http.get("hostname"), 100).rsplit("@", 1)[-1]
    status = http.get("status")
    if not (host or path):
        return None
    return (host, clean(http.get("http_method"), 10), path, status if type(status) is int else None, ",".join(marks))

def dns_name(dns):
    """The name a device asked for, as recorded with the alert; None when there is none."""
    if not isinstance(dns, dict):
        return None
    for field in ("query", "queries", "answer"):
        found = dns.get(field)
        for entry in found if isinstance(found, list) else [found]:
            name = entry.get("rrname") if isinstance(entry, dict) else None
            if isinstance(name, str):
                name = "".join(c for c in name if c.isprintable()).strip().rstrip(".").lower()
                if name:  # the end says who owns the name, so a long one loses its beginning
                    return name if len(name) <= 100 else "…" + name[-99:]
    return None

def prepare(db, database_limit):
    db.execute("PRAGMA journal_mode=WAL")
    page_size=db.execute("PRAGMA page_size").fetchone()[0]
    page_cap=database_limit//(3*page_size)
    if db.execute("PRAGMA page_count").fetchone()[0]>page_cap:
        raise sqlite3.OperationalError("HACZE SCUTELIS database reserve exhausted")
    db.execute(f"PRAGMA max_page_count={page_cap}")
    db.execute("PRAGMA wal_autocheckpoint=128")
    db.execute("CREATE TABLE IF NOT EXISTS alerts (event_id TEXT PRIMARY KEY,timestamp TEXT,severity INTEGER,signature TEXT,signature_id INTEGER,source_ip TEXT,destination_ip TEXT)")
    db.execute("CREATE TABLE IF NOT EXISTS offsets (device INTEGER,inode INTEGER,pos INTEGER,anchor TEXT,PRIMARY KEY(device,inode))")
    db.execute("CREATE TABLE IF NOT EXISTS alert_context (signature_id INTEGER,source_ip TEXT,destination_ip TEXT,host TEXT,method TEXT,path TEXT,status INTEGER,marks TEXT,PRIMARY KEY(signature_id,source_ip,destination_ip))")
    # alert is the rowid in alerts, which is never deleted from or vacuumed.
    db.execute("CREATE TABLE IF NOT EXISTS alert_names (alert INTEGER PRIMARY KEY,name TEXT NOT NULL)")
    visibility["prepare"](db)
    db.execute("CREATE TABLE IF NOT EXISTS counters (name TEXT PRIMARY KEY,value INTEGER NOT NULL)")

def initialize(database, database_limit=2*1024**3):
    os.makedirs(os.path.dirname(database) or ".", exist_ok=True)
    with sqlite3.connect(database, timeout=30) as db:
        prepare(db, database_limit)

def collect(source, database, can_write=lambda: True, database_limit=2*1024**3,
            batch_lines=128, budget_seconds=5.0, state=None, own=()):
    os.makedirs(os.path.dirname(database) or ".", exist_ok=True)
    with sqlite3.connect(database, timeout=30) as db:
        prepare(db, database_limit)
        with open(source,"rb") as f:
            s=os.fstat(f.fileno())
            key=(s.st_dev,s.st_ino)
            row=db.execute("SELECT pos,anchor FROM offsets WHERE device=? AND inode=?",key).fetchone()
            def anchor(pos):
                f.seek(max(0,pos-256))
                return hashlib.sha256(f.read(min(pos,256))).hexdigest()
            pos=row[0] if row and row[0]<=s.st_size and anchor(row[0])==row[1] else 0
            deadline=time.monotonic()+budget_seconds
            more=True
            while more:
                f.seek(pos)
                met, askers={}, {}
                for _ in range(batch_lines):
                    if not can_write():
                        more=False
                        break
                    line=f.readline()
                    if not line.endswith(b"\n"):
                        more=False
                        break
                    pos=f.tell()
                    try:
                        event=json.loads(line)
                        if not isinstance(event,dict):
                            raise ValueError("not object")
                        if event.get("event_type")=="stats":
                            stats=event.get("stats")
                            capture=stats.get("capture") if isinstance(stats,dict) else None
                            if not isinstance(capture,dict):
                                capture={}
                            for field in ("kernel_packets","kernel_drops"):
                                value=capture.get(field)
                                if type(value) is not int or value<0:
                                    continue
                                name="stats_"+field
                                old=db.execute("SELECT value FROM counters WHERE name=?",(name+"_last",)).fetchone()
                                delta=value if old is None or value<old[0] else value-old[0]
                                db.execute("INSERT INTO counters VALUES (?,?) ON CONFLICT(name) DO UPDATE SET value=value+excluded.value",(name,delta))
                                db.execute("INSERT OR REPLACE INTO counters VALUES (?,?)",(name+"_last",value))
                        if event.get("event_type")=="flow":
                            who=visibility["seen_in"](event,own)
                            at=visibility["moment"](event) if who else None
                            if at is not None:
                                for address in who:
                                    first,last=met.get(address,(at,at))
                                    met[address]=min(first,at),max(last,at)
                                    askers[visibility["SELF"]]=met[address]  # since when questions are counted
                        if event.get("event_type")=="dns":
                            asker=visibility["asked_by"](event,own)
                            at=visibility["moment"](event) if asker else None
                            if at is not None:
                                first,last=askers.get(asker,(at,at))
                                askers[asker]=min(first,at),max(last,at)
                        if event.get("event_type")=="alert":
                            a=event.get("alert")
                            if not isinstance(a,dict):
                                raise ValueError("invalid alert")
                            values=(event.get("timestamp"),a.get("severity"),a.get("signature"),a.get("signature_id"),event.get("src_ip"),event.get("dest_ip"))
                            if any(not isinstance(v,(str,int,float,type(None))) for v in values):
                                raise ValueError("invalid field")
                            eid=hashlib.sha256(json.dumps(event,sort_keys=True).encode()).hexdigest()
                            stored=db.execute("INSERT OR IGNORE INTO alerts VALUES (?,?,?,?,?,?,?)",(eid,*values))
                            asked=dns_name(event.get("dns"))
                            if asked and stored.rowcount==1:
                                db.execute("INSERT OR REPLACE INTO alert_names VALUES (?,?)",(stored.lastrowid,asked))
                            request=web_request(event.get("http"))
                            if request and type(values[3]) is int:
                                # Only the newest example per rule and device pair is kept.
                                db.execute("INSERT OR REPLACE INTO alert_context VALUES (?,?,?,?,?,?,?,?)",
                                           (values[3],str(values[4] or ""),str(values[5] or ""),*request))
                    except (ValueError,UnicodeError):
                        db.execute("INSERT INTO counters VALUES ('malformed',1) ON CONFLICT(name) DO UPDATE SET value=value+1")
                db.execute("DELETE FROM alert_context WHERE rowid IN (SELECT rowid FROM alert_context ORDER BY rowid DESC LIMIT -1 OFFSET ?)",(MAX_CONTEXT,))
                visibility["save"](db,met)
                visibility["save"](db,askers,"visibility_names")
                db.execute("DELETE FROM alert_names WHERE alert IN (SELECT alert FROM alert_names ORDER BY alert DESC LIMIT -1 OFFSET ?)",(MAX_NAMES,))
                db.execute("INSERT OR REPLACE INTO offsets VALUES (?,?,?,?)",(*key,pos,anchor(pos)))
                # One transaction per batch keeps progress if the process is stopped.
                db.commit()
                if more and time.monotonic()>=deadline:
                    if state is not None:
                        state["backlog"]=True
                    break
        return db.execute("SELECT COUNT(*) FROM alerts").fetchone()[0]
