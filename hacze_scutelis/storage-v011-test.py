import runpy,tempfile,sqlite3
from pathlib import Path
r=runpy.run_path("storage-health-v011.py")
with tempfile.TemporaryDirectory() as d:
 p=Path(d)/"test.sqlite"
 assert r["database_check"](p)["database_present"] is False
 with sqlite3.connect(p) as db:
  db.execute("PRAGMA journal_mode=WAL")
  db.execute("CREATE TABLE sample (n INTEGER)")
  db.execute("INSERT INTO sample VALUES (1)")
 assert r["database_check"](p)["database_ok"] is True
 assert r["disk_status"](d,minimum_free=0,maximum_usage=101)["storage_ok"] is True
 assert r["disk_status"](d,minimum_free=10**18)["storage_ok"] is False
 print("HACZE_SCUTELIS_STORAGE_TEST_PASSED")
