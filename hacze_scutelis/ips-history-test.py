import json
import runpy
import tempfile
import unittest
from pathlib import Path
read=runpy.run_path(str(Path(__file__).with_name("ips-history.py")))["read"]
class HistoryTests(unittest.TestCase):
    def test_explicit_verdicts(self):
        with tempfile.TemporaryDirectory() as tmp:
            path=Path(tmp)/"eve.json"
            events=[{"event_type":"alert","alert":{"action":a,"signature_id":i},"payload":"private"} for i,a in enumerate(("blocked","allowed","other"))]
            path.write_text("\n".join(map(json.dumps,events))+"\ninvalid\n")
            self.assertEqual([x["verdict"] for x in read(path)],["unknown","detected","blocked"])
            self.assertEqual(len(read(path,"blocked")),1)
            self.assertNotIn("payload",read(path)[0])
            self.assertEqual(len(read(path,limit=1)),1)
            self.assertEqual(read(path,max_bytes=4),[])
    def test_filters(self):
        for args in ({"limit":0},{"limit":201},{"verdict":"other"},{"max_bytes":4194305}):
            with self.assertRaises(ValueError): read("missing",**args)
if __name__=="__main__": unittest.main()
