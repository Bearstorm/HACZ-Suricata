import runpy, tempfile, sqlite3
from datetime import datetime, timezone
from pathlib import Path
read=runpy.run_path(str(Path(__file__).with_name("alert-history-v014.py")))["read"]
with tempfile.TemporaryDirectory() as d:
    root=Path(d)
    assert read(root) is None
    (root/"events").mkdir()
    with sqlite3.connect(root/"events/events.sqlite") as db:
        db.execute("CREATE TABLE alerts (event_id TEXT PRIMARY KEY,timestamp TEXT,severity INTEGER,signature TEXT,signature_id INTEGER,source_ip TEXT,destination_ip TEXT)")
        assert read(root)==[]
        db.executemany("INSERT INTO alerts VALUES (?,?,?,?,?,?,?)",[(str(i),"2026-01-01T00:00:00Z",1,"test",i,"192.0.2.1","192.0.2.2") for i in range(60)])
    rows=read(root)
    assert len(rows)==50 and rows[0][3]==59 and rows[-1][3]==10
    assert len(read(root,1))==50 and read(root,2)==[]
    with sqlite3.connect(root/"events/events.sqlite") as db:
        db.execute("INSERT INTO alerts VALUES ('high','2026-01-01T00:00:00Z',2,'x',99,'192.0.2.3','192.0.2.2')")
    assert [r[3] for r in read(root,2)]==[99]
print("HACZE_SCUTELIS_ALERT_HISTORY_TEST_PASSED")

overview=runpy.run_path(str(Path(__file__).with_name("alert-history-v014.py")))["overview"]
with tempfile.TemporaryDirectory() as d:
    root=Path(d)
    assert overview(root) is None
    (root/"events").mkdir()
    now=datetime(2026,1,2,12,0,tzinfo=timezone.utc)
    with sqlite3.connect(root/"events/events.sqlite") as db:
        db.execute("CREATE TABLE alerts (event_id TEXT PRIMARY KEY,timestamp TEXT,severity INTEGER,signature TEXT,signature_id INTEGER,source_ip TEXT,destination_ip TEXT)")
        stamps=["2025-12-30T12:00:00.000000+0000","2026-01-02T12:30:00.000000+0100","2026-01-02T01:00:00.000000+0000","broken",None]
        db.executemany("INSERT INTO alerts VALUES (?,?,?,?,?,?,?)",[(str(i),s,1,"test",i,"192.0.2.1","192.0.2.2") for i,s in enumerate(stamps)])
    result=overview(root,now)
    assert sum(result["hours"])==2 and sum(result["high"])==2 and result["hours"][23]==1 and result["hours"][12]==1
    assert result["sources"]==[(("192.0.2.1",None),2)] and not result["truncated"]
    assert overview(root,now,limit=2)["truncated"]
    with sqlite3.connect(root/"events/events.sqlite") as db:
        db.executemany("INSERT INTO alerts VALUES (?,?,?,?,?,?,?)",[("t%d"%i,stamps[1],3,"SURICATA UDPv4 invalid checksum",9,"192.0.2.7","192.0.2.2") for i in range(5)])
    result=overview(root,now)
    assert sum(result["hours"])==7 and result["sources"]==[(("192.0.2.1",None),2)]
print("HACZE_SCUTELIS_ALERT_OVERVIEW_TEST_PASSED")
