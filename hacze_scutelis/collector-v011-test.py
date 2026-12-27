import runpy,tempfile,json,sqlite3
from pathlib import Path
r=runpy.run_path(str(Path(__file__).with_name("collector-runtime-v011.py")))
with tempfile.TemporaryDirectory() as d:
 p=Path(d)/"eve.json"
 db=str(Path(d)/"events"/"test.sqlite")
 def alert(n,s): return json.dumps({"event_type":"alert","timestamp":str(n),"alert":{"severity":s,"signature_id":n}})+"\n"
 def stats(n,k): return json.dumps({"event_type":"stats","stats":{"capture":{"kernel_packets":n,"kernel_drops":k}}})+"\n"
 status=Path(d)/"events"/"status.json"
 assert r["cycle"](d,db,status)
 empty=json.loads(status.read_text())
 assert empty["alerts_total"]==0 and empty["last_alert"] is None
 assert sqlite3.connect(db).execute("PRAGMA quick_check").fetchone()==("ok",)
 p.write_text(alert(1,1)+stats(100,2))
 r["scan"](d,db)
 p.rename(Path(d)/"eve.json.1")
 with (Path(d)/"eve.json.1").open("a") as f: f.write(alert(2,2)+stats(150,3))
 p.write_text("bad json\n"+alert(3,3)+stats(10,1)+alert(4,4).rstrip())
 r["scan"](d,db)
 assert r["summary"](db)["alerts_total"]==3
 with p.open("a") as f: f.write("\n")
 r["scan"](d,db)
 r["scan"](d,db)
 s=r["summary"](db)
 assert [s[k] for k in ("alerts_total","alerts_high","alerts_medium","alerts_low","alerts_other","packets_processed","packets_dropped")]==[4,1,1,1,1,160,4]
 r["publish"](Path(d)/"status.json",s)
 assert json.loads((Path(d)/"status.json").read_text())==s
 print("HACZE_SCUTELIS_V011_SELFTEST_PASSED")
