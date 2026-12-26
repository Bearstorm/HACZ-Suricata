"""Fail closed when capture supervisor status is absent or stale."""
import json
import time
from pathlib import Path

def read(root, now=None):
    now = time.time() if now is None else now
    fallback = dict(live_capture=False, mode="diagnostic", capture_reason="status_unavailable", active_interface=None)
    try:
        data = json.loads((Path(root) / "status/capture.json").read_text())
        if not 0 <= now - float(data["timestamp"]) <= 30:
            return fallback
        active = data["live_capture"] is True
        return dict(live_capture=active, mode="ids" if active else "diagnostic",
                    capture_reason=str(data["capture_reason"]), active_interface=data["active_interface"] if active else None)
    except (OSError, ValueError, TypeError, KeyError):
        return fallback
