import runpy, tempfile, json
from pathlib import Path
from datetime import datetime, timezone
read=runpy.run_path(str(Path(__file__).with_name("capture-metrics-v014.py")))["read"]
with tempfile.TemporaryDirectory() as d:
    root=Path(d)
    (root/"logs").mkdir()
    p=root/"logs/eve.json"
    assert read(root,False)["status"]=="inactive"
    assert read(root,True)["status"]=="unavailable"
    now=1800000000
    event={"event_type":"stats","timestamp":datetime.fromtimestamp(now,timezone.utc).isoformat(),"stats":{"capture":{"kernel_packets":1000,"kernel_drops":20}}}
    p.write_text(json.dumps(event)+"\n")
    m=read(root,True,now)
    assert m["status"]=="ok" and m["drop_percent"]==2
    assert read(root,True,now+31)["status"]=="stale"
    assert read(root,False,now)["status"]=="inactive"
    event["stats"]["capture"]["kernel_drops"]=-1
    p.write_text(json.dumps(event)+"\n")
    assert read(root,True,now)["status"]=="unavailable"
print("HACZ_CAPTURE_METRICS_TEST_PASSED")
