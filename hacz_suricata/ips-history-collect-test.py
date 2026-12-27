import runpy,tempfile,unittest,json
from pathlib import Path
from datetime import datetime,timezone
m=runpy.run_path(str(Path(__file__).with_name("ips-history-collect.py")))
class Tests(unittest.TestCase):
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
if __name__=="__main__": unittest.main()
