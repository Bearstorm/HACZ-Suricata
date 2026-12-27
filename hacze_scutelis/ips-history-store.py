"""Experimental bounded local SQLite history store. No external services."""
import sqlite3
import ipaddress
from contextlib import closing
import json
import hashlib
from pathlib import Path
from datetime import datetime, timezone, timedelta

def ingest(path, events, *, max_rows=10000, retention_days=30, now=None):
    if type(max_rows) is not int or not 1<=max_rows<=100000 or type(retention_days) is not int or not 1<=retention_days<=365:
        raise ValueError("Invalid history retention")
    now=now or datetime.now(timezone.utc)
    cutoff=(now-timedelta(days=retention_days)).timestamp()
    with closing(sqlite3.connect(Path(path),timeout=2)) as db, db:
        db.execute("PRAGMA max_page_count=32768")
        db.execute("CREATE TABLE IF NOT EXISTS history (fingerprint TEXT PRIMARY KEY, ts REAL NOT NULL, verdict TEXT NOT NULL, event TEXT NOT NULL)")
        db.execute("CREATE INDEX IF NOT EXISTS history_time ON history(ts)")
        for i,event in enumerate(events):
            if i>=200:
                break
            if not isinstance(event,dict) or event.get("verdict") not in ("blocked","detected","unknown"):
                continue
            fields={"timestamp":64,"source_ip":64,"destination_ip":64,"signature":512,"signature_id":32,"severity":8,"verdict":16,"source_port":5,"destination_port":5,"protocol":16,"category":128,"rule_action":16}
            if event.get("final_action"):
                fields["final_action"]=16
            safe={key:str(event.get(key,""))[:size] for key,size in fields.items()}
            try:
                dt=datetime.fromisoformat(safe["timestamp"])
                if dt.tzinfo is None:
                    continue
                ts=dt.timestamp()
            except (ValueError,OverflowError,OSError):
                continue
            if ts<cutoff or ts>now.timestamp()+300:
                continue
            for key in ("source_ip","destination_ip"):
                try: safe[key]=str(ipaddress.ip_address(safe[key]))
                except ValueError: pass
            for key in ("source_port","destination_port"):
                value=safe[key]
                if not value.isascii() or not value.isdigit() or not 0<=int(value)<=65535:
                    safe[key]=""
            raw=json.dumps(safe,sort_keys=True,ensure_ascii=True)
            fingerprint=hashlib.sha256(raw.encode()).hexdigest()
            db.execute("INSERT OR IGNORE INTO history VALUES (?,?,?,?)",(fingerprint,ts,safe["verdict"],raw))
        db.execute("DELETE FROM history WHERE ts<?",(cutoff,))
        db.execute("DELETE FROM history WHERE fingerprint IN (SELECT fingerprint FROM history ORDER BY (verdict='blocked') DESC,ts DESC,fingerprint DESC LIMIT -1 OFFSET ?)",(max_rows,))
    return True

def read(path, verdict="all", limit=50, *, ip=None, since=None, until=None, severity=None, signature_id=None):
    if verdict not in ("all","blocked","detected","unknown") or type(limit) is not int or not 1<=limit<=200:
        raise ValueError("Invalid history query")
    uri=Path(path).resolve().as_uri()+"?mode=ro"
    db=sqlite3.connect(uri,uri=True,timeout=.5)
    try:
        db.execute("PRAGMA query_only=ON")
        conditions=[]
        params=[]
        if verdict!="all":
            conditions.append("verdict=?")
            params.append(verdict)
        if ip is not None:
            ip=str(ipaddress.ip_address(ip))
            conditions.append("(json_extract(event,'$.source_ip')=? OR json_extract(event,'$.destination_ip')=?)")
            params.extend((ip,ip))
        for value,op in ((since,">="),(until,"<=")):
            if value is not None:
                dt=datetime.fromisoformat(value)
                if dt.tzinfo is None:
                    raise ValueError("Timezone required")
                conditions.append("ts"+op+"?")
                params.append(dt.timestamp())
        if since is not None and until is not None and datetime.fromisoformat(since)>datetime.fromisoformat(until):
            raise ValueError("Invalid date range")
        if severity is not None:
            if type(severity) is not int or severity not in (1,2,3,4):
                raise ValueError("Invalid severity")
            conditions.append("json_extract(event,'$.severity')=?")
            params.append(str(severity))
        if signature_id is not None:
            if type(signature_id) is not int or not 1<=signature_id<=4294967295:
                raise ValueError("Invalid signature ID")
            conditions.append("json_extract(event,'$.signature_id')=?")
            params.append(str(signature_id))
        sql="SELECT event FROM history"+(" WHERE "+" AND ".join(conditions) if conditions else "")+" ORDER BY ts DESC,fingerprint DESC LIMIT ?"
        rows=db.execute(sql,(*params,limit))
        return [json.loads(row[0]) for row in rows]
    finally:
        db.close()
