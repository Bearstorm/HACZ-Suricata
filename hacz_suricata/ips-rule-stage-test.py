import runpy
import tempfile
import unittest
from pathlib import Path
fingerprint=runpy.run_path(str(Path(__file__).with_name("ips-rule-policy.py")))["fingerprint"]
stage=runpy.run_path(str(Path(__file__).with_name("ips-rule-stage.py")))["stage"]
class StageTests(unittest.TestCase):
    def test_stage(self):
        with tempfile.TemporaryDirectory() as d:
            p=Path(d); s=p/"source"; c=p/"candidate"
            s.write_text('alert udp any any -> any any (sid:1; rev:1;)\n')
            c.write_text("previous")
            def fail(path): raise RuntimeError("validation failed")
            with self.assertRaises(RuntimeError): stage(s,{1:fingerprint(s.read_text())},p/"config",c,fail)
            self.assertEqual(c.read_text(),"previous")
            stage(s,{1:fingerprint(s.read_text())},p/"config",c,lambda path: self.assertTrue(path.read_text().startswith("drop ")))
            self.assertTrue(c.read_text().startswith("drop "))
            self.assertTrue(s.read_text().startswith("alert "))
            with self.assertRaises(ValueError): stage(s,{1:fingerprint(s.read_text())},p/"config",s,lambda path: None)
    def test_changed_rule(self):
        with tempfile.TemporaryDirectory() as d:
            p=Path(d); s=p/"source"; c=p/"candidate"
            original='alert udp any any -> any any (sid:1; rev:1;)'
            s.write_text(original.replace("rev:1","rev:2"))
            destination,stale=stage(s,{1:fingerprint(original)},p/"config",c,lambda path: None)
            self.assertEqual(destination,c)
            self.assertEqual(stale,[1])
            self.assertTrue(c.read_text().startswith("alert "))
            with self.assertRaises(ValueError): stage(s,[1],p/"config",c,lambda path: None)
if __name__=="__main__": unittest.main()
