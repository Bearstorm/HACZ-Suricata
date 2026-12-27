"""Bounded local EVE history reader, independent of optional integrations."""
import json
from pathlib import Path
from collections import deque

def classify(event):
    # A final packet verdict takes precedence over an individual rule's action.
    if "verdict" in event:
        verdict=event["verdict"]
        action=verdict.get("action") if isinstance(verdict,dict) else None
        if action in ("drop","reject","blocked"):
            return "blocked"
        if action in ("accept","pass","allowed"):
            return "detected"
        return "unknown"
    return {"blocked":"blocked","allowed":"detected"}.get(str(event["alert"].get("action")),"unknown")

def read(path, verdict="all", limit=50, max_bytes=4194304):
    if verdict not in ("all","blocked","detected","unknown") or type(limit) is not int or not 1<=limit<=200 or type(max_bytes) is not int or not 1<=max_bytes<=4194304:
        raise ValueError("Invalid history filter")
    result=deque(maxlen=limit)
    with Path(path).open("rb") as stream:
        end=stream.seek(0,2)
        start=max(0,end-max_bytes)
        stream.seek(start)
        if start:
            stream.readline(end-start)
        for line in stream.read(max_bytes).splitlines():
            try:
                event=json.loads(line)
            except (ValueError,UnicodeError):
                continue
            if not isinstance(event,dict) or event.get("event_type")!="alert" or not isinstance(event.get("alert"),dict):
                continue
            alert=event["alert"]
            action=classify(event)
            if verdict!="all" and verdict!=action:
                continue
            def safe(value,n):
                return str(value)[:n] if isinstance(value,(str,int)) else ""
            result.append({"timestamp":safe(event.get("timestamp"),64),"source_ip":safe(event.get("src_ip"),64),"destination_ip":safe(event.get("dest_ip"),64),"signature":safe(alert.get("signature"),512),"signature_id":safe(alert.get("signature_id"),32),"severity":safe(alert.get("severity"),8),"verdict":action})
    return list(reversed(result))
