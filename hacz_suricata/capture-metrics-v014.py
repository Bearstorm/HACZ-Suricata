"""Bounded read of EVE statistics; expose only aggregate counters."""
import json
from datetime import datetime
from pathlib import Path
import time

def sample(line):
    event=json.loads(line)
    if event.get("event_type")!="stats":
        return None
    date=datetime.fromisoformat(event["timestamp"])
    if date.tzinfo is None:
        return None
    stats=event["stats"]
    cap=stats["capture"]
    packets=cap["kernel_packets"]
    drops=cap["kernel_drops"]
    if type(packets) is not int or type(drops) is not int or not 0 <= drops <= packets:
        return None
    decoder=stats.get("decoder",{})
    size=decoder.get("bytes")
    uptime=stats.get("uptime")
    return dict(stamp=date.timestamp(),timestamp=event["timestamp"],packets=packets,drops=drops,
                bytes=size if type(size) is int and size>=0 else None,
                uptime=uptime if type(uptime) is int and uptime>=0 else None)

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
        latest=None
        for line in reversed(lines):
            try:
                s=sample(line)
                if s is None:
                    continue
                if latest is None:
                    if not 0 <= now-s["stamp"] <= 30:
                        return {"status":"stale"}
                    latest=s
                    packets=s["packets"]
                    drops=s["drops"]
                    result={"status":"ok","packets":packets,"drops":drops,
                            "drop_percent":round(100*drops/packets,2) if packets else None,
                            "timestamp":s["timestamp"]}
                    continue
                dt=latest["stamp"]-s["stamp"]
                if not 0 < dt <= 30:
                    break
                a,b=latest["uptime"],s["uptime"]
                if a is None or b is None or a<=b or abs((a-b)-dt)>3:
                    break
                if any(latest[k]<s[k] for k in ("packets","drops")):
                    break
                result["packets_per_second"]=round((latest["packets"]-s["packets"])/dt,1)
                if latest["bytes"] is not None and s["bytes"] is not None and latest["bytes"]>=s["bytes"]:
                    result["decoded_mbps"]=round((latest["bytes"]-s["bytes"])*8/dt/1000000,3)
                break
            except (ValueError,TypeError,KeyError,AttributeError,OverflowError):
                continue
    except OSError:
        pass
    return result
