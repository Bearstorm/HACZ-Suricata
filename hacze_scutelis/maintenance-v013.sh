#!/bin/sh
set -eu

mkdir -p /data/status

while true; do
    python3 - <<'PY'
import json
import os
import runpy
from datetime import datetime, timezone

def read(path):
    if os.path.isfile(path):
        with open(path) as f:
            return f.read().strip()
    return None

guard=runpy.run_path("/storage-guard-v011.py")
health=runpy.run_path("/storage-health-v011.py")
status = {
    "version": "0.18.2",
    "suricata_version": "7.0.10",
    "mode": "diagnostic",
    "live_capture": False,
    "last_rule_update": read("/data/last_update"),
    "last_selftest": read("/data/last_selftest"),
    "last_maintenance": datetime.now(timezone.utc).isoformat()
}

rotation=runpy.run_path("/log-rotation-v011.py")
status["rotation_candidates"]=len(rotation["candidates"]("/data"))
status.update(guard["storage_status"]("/data"))
status.update(health["database_check"]("/data/events/events.sqlite"))

with open("/data/status/status.json.tmp", "w") as f:
    json.dump(status, f, indent=2)

os.replace("/data/status/status.json.tmp",
           "/data/status/status.json")

if os.environ.get("HACZE_SCUTELIS_HEARTBEAT"):
    with open(os.environ["HACZE_SCUTELIS_HEARTBEAT"],"w") as heartbeat:
        heartbeat.write("alive")
print("HACZE SCUTELIS MAINTENANCE PASSED", flush=True)
PY

    sleep 3600
done
