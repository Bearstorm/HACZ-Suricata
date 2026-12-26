"""Read-only preflight for a dedicated passive capture interface."""
import json
import re
from pathlib import Path

def check(options, sysnet=Path("/sys/class/net"), route=Path("/proc/net/route")):
    if options.get("live_capture", False) is not True:
        return {"ready": False, "reason": "disabled"}
    name = options.get("capture_interface", "")
    if not isinstance(name, str) or not re.fullmatch(r"[A-Za-z0-9_.-]{1,15}", name) or name == "lo":
        return {"ready": False, "reason": "invalid_interface"}
    try:
        if not (sysnet / name).is_dir():
            return {"ready": False, "reason": "interface_missing"}
        if (sysnet / name / "type").read_text().strip() != "1":
            return {"ready": False, "reason": "not_ethernet"}
        if any(line.split()[0] == name for line in route.read_text().splitlines()[1:] if line.strip()):
            return {"ready": False, "reason": "interface_has_ipv4_routes"}
        if (sysnet / name / "carrier").read_text().strip() != "1":
            return {"ready": False, "reason": "no_carrier"}
    except OSError:
        return {"ready": False, "reason": "preflight_unavailable"}
    return {"ready": False, "reason": "host_isolation_not_verified"}

if __name__ == "__main__":
    try:
        options = json.loads(Path("/data/options.json").read_text())
        print(json.dumps(check(options)))
    except (OSError, ValueError, TypeError, AttributeError):
        print(json.dumps({"ready": False, "reason": "invalid_options"}))
