"""Read-only bounded alert history. No packet payloads or writes."""
import sqlite3
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path

def read(root, severity=None):
    path=Path(root)/"events/events.sqlite"
    if not path.is_file():
        return None
    try:
        db=sqlite3.connect(path.resolve().as_uri()+"?mode=ro",uri=True,timeout=0.5)
        try:
            db.execute("PRAGMA query_only=ON")
            # Bounded by insertion order; avoids a full-table sort.
            return db.execute("SELECT timestamp,severity,substr(signature,1,512),signature_id,substr(source_ip,1,64),substr(destination_ip,1,64) FROM alerts WHERE ?1 IS NULL OR severity=?1 ORDER BY rowid DESC LIMIT 50",(severity,)).fetchall()
        finally:
            db.close()
    except (sqlite3.Error,OSError):
        return None

def overview(root, now=None, limit=50000, who=None):
    """Last 24 hours from the newest rows only: hourly counts and top sources as ((address, device), count).

    Technical remarks of the engine are in the hourly counts but do not make a device a top source."""
    path=Path(root)/"events/events.sqlite"
    if not path.is_file():
        return None
    now=now or datetime.now(timezone.utc)
    hours=[0]*24
    high=[0]*24
    sources=Counter()
    seen=0
    try:
        db=sqlite3.connect(path.resolve().as_uri()+"?mode=ro",uri=True,timeout=0.5)
        try:
            db.execute("PRAGMA query_only=ON")
            for stamp,severity,source,technical in db.execute("SELECT timestamp,severity,substr(source_ip,1,64),severity=3 AND signature LIKE 'SURICATA %' FROM alerts ORDER BY rowid DESC LIMIT ?",(limit,)):
                seen+=1
                try:
                    age=(now-datetime.fromisoformat(stamp)).total_seconds()
                except (TypeError,ValueError):
                    continue
                if not 0<=age<86400:
                    continue
                index=23-int(age//3600)
                hours[index]+=1
                if severity==1:
                    high[index]+=1
                if source and not technical:
                    sources[source,who(source,now.timestamp()-age) if who else None]+=1
        finally:
            db.close()
    except (sqlite3.Error,OSError):
        return None
    return {"hours":hours,"high":high,"sources":sources.most_common(5),"truncated":seen>=limit}
