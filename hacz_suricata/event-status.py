import json
import os

def event_status():
    path = "/data/events/status.json"

    result = {
        "alerts_total": None,
        "alerts_high": None,
        "alerts_medium": None,
        "alerts_low": None,
        "last_alert": None,
        "packets_processed": None,
        "packets_dropped": None
    }

    if os.path.isfile(path):
        with open(path) as f:
            saved = json.load(f)
        for key in result:
            result[key] = saved.get(key)

    return result
