import runpy
import tempfile
import unittest
from datetime import datetime,timezone,timedelta
from pathlib import Path
HERE=Path(__file__).parent
store=runpy.run_path(str(HERE/"ips-history-store.py"))
render=runpy.run_path(str(HERE/"ips-history-panel.py"))["render"]
class HistoryPanelTests(unittest.TestCase):
    def test_filters_and_html(self):
        with tempfile.TemporaryDirectory() as tmp:
            p=Path(tmp)/"history.sqlite"
            now=datetime.now(timezone.utc)
            store["ingest"](p,[{"timestamp":now.isoformat(),"source_ip":"192.0.2.1","destination_ip":"198.51.100.1","signature":"<script>alert(1)</script>","signature_id":"123","severity":"1","verdict":"blocked"},{"timestamp":(now-timedelta(days=1)).isoformat(),"source_ip":"192.0.2.2","signature":"other","signature_id":"456","severity":"2","verdict":"detected"}],now=now)
            rows=store["read"](p,"blocked",ip="192.0.2.1",since=(now-timedelta(hours=1)).isoformat(),severity=1,signature_id=123)
            self.assertEqual(len(rows),1)
            self.assertEqual(store["read"](p,ip="192.0.2.3"),[])
            self.assertEqual(len(store["read"](p,until=(now-timedelta(hours=1)).isoformat())),1)
            self.assertIn("Zablokované",render(p,verdict="blocked"))
            self.assertIn("&lt;script&gt;",render(p))
            self.assertNotIn("<script>",render(p))
            self.assertIn("Žiadne",render(p,ip="192.0.2.3"))
            for kwargs in ({"ip":"bad"},{"since":"2026-01-01"},{"severity":0},{"signature_id":0}):
                with self.assertRaises(ValueError): store["read"](p,**kwargs)
                self.assertIn("nedostupná",render(p,**kwargs))
    def test_incident_detail_and_safe_rule_link(self):
        with tempfile.TemporaryDirectory() as tmp:
            p=Path(tmp)/"history.sqlite"
            now=datetime.now(timezone.utc)
            store["ingest"](p,[{"timestamp":now.isoformat(),"verdict":"blocked",
                "signature_id":"123","signature":"Test","source_port":12345,
                "destination_port":443,"protocol":"TCP","category":"<unsafe>",
                "rule_action":"blocked"},{"timestamp":now.isoformat(),"verdict":"unknown",
                "signature_id":'12"><script>',"signature":"Invalid SID",
                "destination_port":99999}],now=now)
            result=render(p)
            self.assertIn('href="./?rule_search=123#ips"',result)
            self.assertEqual(result.count("href="),1)
            for value in ("12345","443","TCP","&lt;unsafe&gt;","blocked"):
                self.assertIn(value,result)
            self.assertNotIn("<script>",result)
            self.assertNotIn("99999",result)

    def test_missing(self):
        with tempfile.TemporaryDirectory() as tmp:
            self.assertIn("nedostupná",render(Path(tmp)/"missing.sqlite"))
if __name__=="__main__": unittest.main()
