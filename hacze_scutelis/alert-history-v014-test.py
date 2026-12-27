import runpy, tempfile, sqlite3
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
print("HACZE_SCUTELIS_ALERT_HISTORY_TEST_PASSED")
