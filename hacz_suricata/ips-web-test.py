import runpy
import html
import subprocess
import unittest
panel=runpy.run_path("/web-v013.py")["ips_panel"]
def t(en,sk): return en
class PanelTests(unittest.TestCase):
    def test_inventory(self):
        self.assertIn("1500",panel(t,html.escape,lambda:{"eth0":{"physical":True,"mtu":1500}}))
        self.assertIn("&lt;test&gt;",panel(t,html.escape,lambda:{"<test>":{"physical":True,"mtu":1500}}))
        self.assertIn("No physical",panel(t,html.escape,lambda:{}))
    def test_errors(self):
        for error,expected in [(OSError(),"files unavailable"),(subprocess.TimeoutExpired("ip",10),"timed out"),(subprocess.CalledProcessError(1,"ip"),"query failed"),(ValueError(),"Invalid inventory")]:
            def fail(): raise error
            self.assertIn(expected,panel(t,html.escape,fail))
    def test_packaged_reader(self):
        self.assertIn("No physical",panel(t,html.escape))
if __name__=="__main__": unittest.main()
