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

# Requested addresses are kept without anything that can hold a secret.
scrub = runpy.run_path(str(Path(__file__).with_name("incremental-collector-v011.py")))
got = scrub["web_request"]({"hostname": "u:pw@nas.local", "http_method": "GET", "status": 200,
    "url": "http://u:pw@nas.local/api/webhook/abc123/0123456789012345678901234567/x?passwd=hunter2%0d%0a#f"})
assert got == ("nas.local", "GET", "/api/webhook/\u2026/\u2026/x?\u2026", 200, "newline"), got
assert scrub["web_request"](None) is None and "pw" not in repr(got) and "hunter2" not in repr(got)
with __import__("tempfile").TemporaryDirectory() as d:
    source, base = Path(d) / "eve.json", str(Path(d) / "events.sqlite")
    event = {"event_type": "alert", "timestamp": "t", "src_ip": "192.0.2.1", "dest_ip": "192.0.2.2",
             "alert": {"severity": 1, "signature": "x", "signature_id": 7}, "http": {"hostname": "cam", "url": "/a?token=zzz"}}
    source.write_text(__import__("json").dumps(event) + "\n")
    scrub["collect"](source, base)
    db = __import__("sqlite3").connect(base)
    assert db.execute("SELECT signature_id,host,path FROM alert_context").fetchall() == [(7, "cam", "/a?\u2026")]
    db.close()
print("HACZE SCUTELIS REQUEST CONTEXT TEST PASSED")

# The name a device asked for, in the formats of Suricata 7 and 8.
name = scrub["dns_name"]
assert name({"query": [{"rrname": "Api.Example.CC."}]}) == name({"queries": [{"rrname": "api.example.cc"}]}) == name({"query": {"rrname": "api.example.cc"}}) == "api.example.cc"
assert name(None) is name([]) is name({"query": "x"}) is name({"query": [{"rrname": 5}]}) is name({"query": [{"rrname": "."}]}) is None
assert len(name({"query": [{"rrname": "a" * 300 + ".example.cc"}]})) == 100 and name({"query": [{"rrname": "a" * 300 + ".example.cc"}]}).endswith("a.example.cc")
assert name({"query": [{"rrname": "a\n\x1b.cc"}]}) == "a.cc"
print("HACZE SCUTELIS DNS NAME TEST PASSED")
