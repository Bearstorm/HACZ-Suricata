import runpy
import unittest
from pathlib import Path
render=runpy.run_path(str(Path(__file__).with_name("ips-rule-policy.py")))["render"]
A='alert udp any any -> any any (msg:"test"; sid:1; rev:1;)'
B='drop tcp any any -> any any (msg:"test"; sid:2; rev:1;)'
class PolicyTests(unittest.TestCase):
    def test_default_alert(self):
        self.assertEqual(render(B,[]),B.replace("drop","alert",1)+"\n")
    def test_opt_in(self):
        self.assertEqual(render(A,[1]),A.replace("alert","drop",1)+"\n")
    def test_selective(self):
        self.assertEqual(render(A+"\n"+B,[1]),A.replace("alert","drop",1)+"\n"+B.replace("drop","alert",1)+"\n")
    def test_invalid(self):
        for source,ids in [(A,[2]),(A,[True]),(A+"\n"+A,[]),("bad",[]),(A.replace("alert","pass",1),[])]:
            with self.subTest(source=source,ids=ids), self.assertRaises(ValueError):
                render(source,ids)
    def test_reviewed(self):
        module=runpy.run_path(str(Path(__file__).with_name("ips-rule-policy.py")))
        approved={1:module["fingerprint"](A)}
        for rule in (A.replace("rev:1","rev:2"),A.replace('msg:"test"','msg:"changed"')):
            result,stale=module["render_reviewed"](rule,approved)
            self.assertTrue(result.startswith("alert "))
            self.assertEqual(stale,[1])
        result,stale=module["render_reviewed"](A,approved)
        self.assertTrue(result.startswith("drop "))
        self.assertEqual(stale,[])
if __name__=="__main__":
    unittest.main()
