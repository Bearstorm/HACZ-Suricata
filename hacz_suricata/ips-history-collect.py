"""Bounded incremental history ingestion for an isolated IPS EVE stream."""
import os
import stat
import json
import runpy
import shutil
from pathlib import Path
HERE=Path(__file__).parent
store=runpy.run_path(str(HERE/"ips-history-store.py"))
classify=runpy.run_path(str(HERE/"ips-history.py"))["classify"]
def collect(eve, database, cursor, *, min_free=5*1024**3, batch_bytes=1048576,max_rows=10000,retention_days=30):
    if type(batch_bytes) is not int or not 65537<=batch_bytes<=4194304:
        raise ValueError("Invalid collection budget")
    eve,database,cursor=map(Path,(eve,database,cursor))
    if shutil.disk_usage(database.parent).free<min_free:
        return {"state":"storage_guard","events":0}
    try:
        prior=json.loads(cursor.read_text())
    except (OSError,ValueError):
        prior={}
    if not isinstance(prior,dict):
        prior={}
    fd=os.open(eve,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
    with os.fdopen(fd,"rb") as stream:
        info=os.fstat(stream.fileno())
        if not stat.S_ISREG(info.st_mode):
            raise ValueError("EVE must be a regular file")
        identity=[info.st_dev,info.st_ino]
        offset=prior.get("offset",0) if prior.get("identity")==identity else 0
        if type(offset) is not int or not 0<=offset<=info.st_size:
            offset=0
        stream.seek(offset)
        events=[]
        skipping=prior.get("skipping") is True and prior.get("identity")==identity and offset==prior.get("offset")
        skipped=0
        invalid=0
        remaining=batch_bytes
        while remaining>=65537 and len(events)<200:
            pos=stream.tell()
            line=stream.readline(min(remaining,65537))
            if not line:
                break
            if skipping or len(line)==65537:
                if not skipping: skipped+=1
                skipping=not line.endswith(b"\n")
                remaining-=len(line)
                continue
            if not line.endswith(b"\n"):
                stream.seek(pos)
                break
            remaining-=len(line)
            try:
                event=json.loads(line)
            except (ValueError,UnicodeError):
                invalid+=1
                continue
            if not isinstance(event,dict) or event.get("event_type")!="alert" or not isinstance(event.get("alert"),dict):
                continue
            alert=event["alert"]
            events.append({"timestamp":event.get("timestamp",""),"source_ip":event.get("src_ip",""),"destination_ip":event.get("dest_ip",""),"signature":alert.get("signature",""),"signature_id":alert.get("signature_id",""),"severity":alert.get("severity",""),"source_port":event.get("src_port",""),"destination_port":event.get("dest_port",""),"protocol":event.get("proto",""),"category":alert.get("category",""),"rule_action":alert.get("action",""),"final_action":event["verdict"].get("action","") if isinstance(event.get("verdict"),dict) else "","verdict":classify(event)})
        offset=stream.tell()
    store["ingest"](database,events,max_rows=max_rows,retention_days=retention_days)
    import tempfile
    fd,name=tempfile.mkstemp(prefix=".cursor-",dir=cursor.parent)
    try:
        with os.fdopen(fd,"w") as out:
            json.dump({"identity":identity,"offset":offset,"skipping":skipping},out)
            out.flush()
            os.fsync(out.fileno())
        os.replace(name,cursor)
    finally:
        if os.path.exists(name): os.unlink(name)
    return {"state":"ok","events":len(events),"oversized":skipped,"invalid":invalid,"skipping":skipping,"offset":offset}
