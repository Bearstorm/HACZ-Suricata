import sqlite3
import json
import hashlib
import sys
import os

def collect(source, database):
    os.makedirs(os.path.dirname(database), exist_ok=True)

    with sqlite3.connect(database, timeout=30) as db:
        db.execute("PRAGMA journal_mode=WAL")
        db.execute("""
            CREATE TABLE IF NOT EXISTS alerts (
                event_id TEXT PRIMARY KEY,
                timestamp TEXT,
                severity INTEGER,
                signature TEXT,
                signature_id INTEGER,
                source_ip TEXT,
                destination_ip TEXT
            )
        """)

        with open(source) as f:
            for line in f:
                if not line.endswith("\n"):
                    break

                event = json.loads(line)

                if event.get("event_type") != "alert":
                    continue

                alert = event.get("alert", {})

                event_id = hashlib.sha256(
                    json.dumps(
                        event, sort_keys=True
                    ).encode()
                ).hexdigest()

                db.execute("""
                    INSERT OR IGNORE INTO alerts
                    VALUES (?, ?, ?, ?, ?, ?, ?)
                """, (
                    event_id,
                    event.get("timestamp"),
                    alert.get("severity"),
                    alert.get("signature"),
                    alert.get("signature_id"),
                    event.get("src_ip"),
                    event.get("dest_ip")
                ))

        db.commit()

        return db.execute(
            "SELECT COUNT(*) FROM alerts"
        ).fetchone()[0]

if __name__ == "__main__":
    source = sys.argv[1]
    database = sys.argv[2]

    print("HACZE SCUTELIS DATABASE ALERTS:",
          collect(source, database), flush=True)
