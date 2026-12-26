"""Bounded read of EVE statistics, never reads or exposes packet payloads."""
import json
from datetime import datetime
from pathlib import Path
import time

def read(root, active, now=None):
    now = time.time() if now is None else now
    result = {"status":"inactive" if not active else "unavailable"}
    if not active:
        return result
    try:
        with (Path(root)/"logs/eve.json").open("rb") as f:
            size=f.seek(0,2)
            offset=max(0,size-2*1024*1024)
            f.seek(offset)
            if offset:
                f.readline()
            lines=f.read(2*1024*1024).splitlines()
        for line in reversed(lines):
            try:
                event=json.loads(line)
                if event.get("event_type")!="stats":
                    continue
                stamp=datetime.fromisoformat(event["timestamp"]).timestamp()
                if not 0 <= now-stamp <= 30:
                    return {"status":"stale"}
                cap=event["stats"]["capture"]
                packets=cap["kernel_packets"]
                drops=cap["kernel_drops"]
                if type(packets) is not int or type(drops) is not int or not 0 <= drops <= packets:
                    continue
                return {"status":"ok","packets":packets,"drops":drops,
                        "drop_percent":round(100*drops/packets,2) if packets else None,
                        "timestamp":event["timestamp"]}
            except (ValueError,TypeError,KeyError,AttributeError,OverflowError):
                continue
    except OSError:
        pass
    return result
