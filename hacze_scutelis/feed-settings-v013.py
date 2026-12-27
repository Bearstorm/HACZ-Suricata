import json
import os
import tempfile
from pathlib import Path

KEYS = ("rule_feed", "additional_sources", "update_interval_hours")
EXTRA = ("oisf/trafficid", "abuse.ch/sslbl-blacklist", "abuse.ch/feodotracker")

def effective(path):
    path = Path(path)
    base = json.loads(path.read_text()) if path.exists() else {}
    if not isinstance(base, dict):
        raise ValueError("Invalid configuration")
    override = path.parent / "status/feed-settings.json"
    if override.exists():
        saved = json.loads(override.read_text())
        if not isinstance(saved, dict) or set(saved) != set(KEYS):
            raise ValueError("Invalid feed preferences")
        base.update(saved)
    return base

def save(path, values, validate):
    path = Path(path)
    if set(values) != set(KEYS):
        raise ValueError("Invalid feed preferences")
    raw = effective(path)
    raw.update(values)
    validate(raw)
    target = path.parent / "status/feed-settings.json"
    target.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp = tempfile.mkstemp(dir=target.parent, prefix=".feeds-")
    try:
        with os.fdopen(fd, "w") as f:
            json.dump(values, f)
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp, target)
    finally:
        if os.path.exists(tmp):
            os.unlink(tmp)
