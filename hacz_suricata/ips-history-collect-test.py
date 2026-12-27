import runpy,tempfile,unittest,json
from pathlib import Path
from datetime import datetime,timezone
m=runpy.run_path(str(Path(__file__).with_name("ips-history-collect.py")))
class Tests(unittest.TestCase):
    def test_verdict_precedence(self):
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp)
            eve=root/"eve"
            now=datetime.now(timezone.utc).isoformat()
            rows=[dict(timestamp=now,event_type="alert",alert=dict(action=action,signature_id=i),
                       verdict={"action":final}) for i,(action,final) in enumerate(
                        [("allowed","drop"),("blocked","accept"),("allowed","other")],1)]
            eve.write_text("".join(json.dumps(row)+"\n" for row in rows))
            read=runpy.run_path(str(Path(__file__).with_name("ips-history.py")))["read"]
            m["collect"](eve,root/"db",root/"cursor",min_free=0)
            for events in (read(eve),m["store"]["read"](root/"db")):
                self.assertEqual({row["signature_id"]:row["verdict"] for row in events},
                                 {"1":"blocked","2":"detected","3":"unknown"})
            self.assertEqual(m["store"]["read"](root/"db","blocked")[0]["final_action"],"drop")

    def test_incremental(self):
        with tempfile.TemporaryDirectory() as tmp:
            p=Path(tmp); eve=p/"eve"; db=p/"db"; cursor=p/"cursor"
            event={"timestamp":datetime.now(timezone.utc).isoformat(),"event_type":"alert","alert":{"action":"blocked","signature_id":1}}
            raw=json.dumps(event)
            eve.write_text(raw)
            self.assertEqual(m["collect"](eve,db,cursor,min_free=0)["events"],0)
            with eve.open("a") as f: f.write("\n")
            self.assertEqual(m["collect"](eve,db,cursor,min_free=0)["events"],1)
            self.assertEqual(m["collect"](eve,db,cursor,min_free=0)["events"],0)
            self.assertEqual(len(m["store"]["read"](db)),1)
            self.assertEqual(m["collect"](eve,db,cursor,min_free=10**30)["state"],"storage_guard")
            eve.rename(p/"old"); eve.write_text(raw+"\n")
            self.assertEqual(m["collect"](eve,db,cursor,min_free=0)["events"],1)
            self.assertEqual(len(m["store"]["read"](db)),1)
    def test_oversized_and_resume(self):
        with tempfile.TemporaryDirectory() as tmp:
            p=Path(tmp); eve=p/"eve"; db=p/"db"; cursor=p/"cursor"
            event={"timestamp":datetime.now(timezone.utc).isoformat(),"event_type":"alert","src_ip":"2001:0db8:0:0:0:0:0:1","alert":{"action":"blocked","signature_id":2}}
            eve.write_bytes(b"x"*200000+b"\n"+json.dumps(event).encode()+b"\n")
            results=[m["collect"](eve,db,cursor,min_free=0,batch_bytes=65537) for _ in range(6)]
            self.assertEqual(sum(r["oversized"] for r in results),1)
            self.assertEqual(sum(r["events"] for r in results),1)
            self.assertEqual(len(m["store"]["read"](db,ip="2001:db8::1")),1)
            self.assertFalse(results[-1]["skipping"])
    def test_worker_lock_and_invalid(self):
        import fcntl
        service=runpy.run_path(str(Path(__file__).with_name("ips-history-service.py")))
        with tempfile.TemporaryDirectory() as tmp:
            p=Path(tmp); state=p/"state"; state.mkdir()
            (p/"eve.json").write_text("invalid json\n")
            with (state/"collector.lock").open("a") as lock:
                fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
                self.assertEqual(service["tick"](p,state,min_free=0)["state"],"collector_busy")
                self.assertFalse((state/"cursor.json").exists())
            result=service["tick"](p,state,min_free=0)
            self.assertEqual(result["state"],"ok")
            self.assertEqual(result["invalid"],1)
            self.assertEqual(service["tick"](p,state,min_free=0)["invalid"],0)
    def test_retention_when_engine_stopped(self):
        service=runpy.run_path(str(Path(__file__).with_name("ips-history-service.py")))
        with tempfile.TemporaryDirectory() as tmp:
            p=Path(tmp); state=p/"state"; state.mkdir()
            from datetime import timedelta
            now=datetime.now(timezone.utc)
            rows=[{"timestamp":(now-timedelta(days=d)).isoformat(),"verdict":"blocked","signature_id":d+1} for d in (0,2,5)]
            db=state/"history.sqlite"
            m["store"]["ingest"](db,rows)
            self.assertEqual(len(m["store"]["read"](db)),3)
            self.assertEqual(service["tick"](p,state,min_free=0,retention_days=1)["state"],"waiting_for_eve")
            self.assertEqual(len(m["store"]["read"](db)),1)
if __name__=="__main__": unittest.main()
