#!/bin/sh
set -eu

mkdir -p /data/selftest

DB=/data/selftest/events-test.sqlite

rm -f "$DB" "$DB-wal" "$DB-shm"

python3 /event-collector.py \
    /data/selftest/eve.json "$DB"

python3 /event-collector.py \
    /data/selftest/eve.json "$DB"

python3 - <<'PY'
import sqlite3

with sqlite3.connect(
    "/data/selftest/events-test.sqlite"
) as db:
    count = db.execute(
        "SELECT COUNT(*) FROM alerts"
    ).fetchone()[0]

    signature = db.execute(
        "SELECT signature FROM alerts LIMIT 1"
    ).fetchone()

    assert count == 1, "Duplicate detection failed"
    assert signature[0] == "HACZE SCUTELIS IDS SELFTEST"

print("HACZE SCUTELIS SQLITE SELFTEST PASSED")
print("HACZE SCUTELIS DUPLICATE PROTECTION PASSED")
PY
