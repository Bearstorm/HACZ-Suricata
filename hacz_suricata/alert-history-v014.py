"""Read-only bounded alert history. No packet payloads or writes."""
import sqlite3
from pathlib import Path

def read(root):
    path=Path(root)/"events/events.sqlite"
    if not path.is_file():
        return None
    try:
        db=sqlite3.connect(path.resolve().as_uri()+"?mode=ro",uri=True,timeout=0.5)
        try:
            db.execute("PRAGMA query_only=ON")
            # Bounded by insertion order; avoids a full-table sort.
            return db.execute("SELECT timestamp,severity,substr(signature,1,512),signature_id,substr(source_ip,1,64),substr(destination_ip,1,64) FROM alerts ORDER BY rowid DESC LIMIT 50").fetchall()
        finally:
            db.close()
    except (sqlite3.Error,OSError):
        return None
