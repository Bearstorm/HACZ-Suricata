#!/bin/sh
set -eu

mkdir -p /data/status

while true; do
    find /data/logs /data/selftest \
        -type f -mtime +30 -delete

    LOG_BYTES=$(du -sb /data/logs /data/selftest \
        | awk '{s+=$1} END {print s+0}')

    if [ "$LOG_BYTES" -gt 1073741824 ]; then
        echo "HACZE SCUTELIS WARNING: Log storage exceeds 1 GiB"
    fi

    python3 - <<'PY'
import json
import os
from datetime import datetime, timezone

def read(path):
    if os.path.isfile(path):
        with open(path) as f:
            return f.read().strip()
    return None

status = {
    "version": "0.10.0",
    "suricata_version": "7.0.10",
    "mode": "diagnostic",
    "live_capture": False,
    "last_rule_update": read("/data/last_update"),
    "last_selftest": read("/data/last_selftest"),
    "last_maintenance": datetime.now(timezone.utc).isoformat()
}

with open("/data/status/status.json.tmp", "w") as f:
    json.dump(status, f, indent=2)

os.replace("/data/status/status.json.tmp",
           "/data/status/status.json")

print("HACZE SCUTELIS MAINTENANCE PASSED", flush=True)
PY

    sleep 3600
done
