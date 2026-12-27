import runpy
import tempfile
import unittest
from pathlib import Path
from datetime import datetime,timezone,timedelta
m=runpy.run_path(str(Path(__file__).with_name("ips-history-store.py")))
class StoreTests(unittest.TestCase):
    def test_retention_and_dedup(self):
        with tempfile.TemporaryDirectory() as tmp:
            p=Path(tmp)/"history.sqlite"
            now=datetime.now(timezone.utc)
            events=[{"timestamp":(now-timedelta(days=i)).isoformat(),"verdict":"blocked","signature_id":str(i),"payload":"private"} for i in range(5)]
            for _ in range(2):
                m["ingest"](p,events,max_rows=2,retention_days=3,now=now)
            rows=m["read"](p)
            self.assertEqual([x["signature_id"] for x in rows],["0","1"])
            self.assertNotIn("payload",rows[0])
            self.assertEqual(m["read"](p,"detected"),[])
            m["ingest"](p,[],retention_days=1,now=now+timedelta(days=3))
            self.assertEqual(m["read"](p),[])
    def test_blocked_priority_with_age_limit(self):
        with tempfile.TemporaryDirectory() as tmp:
            p=Path(tmp)/"history.sqlite"
            now=datetime.now(timezone.utc)
            events=[{"timestamp":(now-timedelta(hours=i)).isoformat(),
                     "verdict":v,"signature_id":str(i)}
                    for i,v in enumerate(("detected","unknown","blocked","blocked"))]
            m["ingest"](p,events,max_rows=2,now=now)
            self.assertEqual([x["signature_id"] for x in m["read"](p)],["2","3"])
            m["ingest"](p,[],max_rows=2,retention_days=1,now=now+timedelta(days=2))
            self.assertEqual(m["read"](p),[])
    def test_invalid(self):
        with self.assertRaises(ValueError): m["ingest"]("unused",[],max_rows=0)
        with self.assertRaises(ValueError): m["read"]("unused",limit=201)
if __name__=="__main__": unittest.main()
