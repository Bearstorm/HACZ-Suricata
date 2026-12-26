import runpy
import tempfile
import unittest
from pathlib import Path
deactivate=runpy.run_path(str(Path(__file__).with_name("ips-emergency.py")))["deactivate"]
class EmergencyTests(unittest.TestCase):
    def test_reload_failure(self):
        for rollback_ok in (True,False):
            with tempfile.TemporaryDirectory() as d:
                p=Path(d)/"rules"; p.write_text("previous")
                calls=[]
                def stage(*args):
                    p.write_text("alert")
                    return p, []
                def reload(socket):
                    calls.append(p.read_text())
                    if len(calls)==1 or not rollback_ok: raise RuntimeError("failed")
                deactivate.__globals__["stage"]=stage
                with self.assertRaisesRegex(RuntimeError,"previous policy reloaded" if rollback_ok else "active policy unknown"):
                    deactivate("source","config",p,"socket",reload)
                self.assertEqual(calls,["alert","previous"])
                self.assertEqual(p.read_text(),"previous")
if __name__=="__main__": unittest.main()
