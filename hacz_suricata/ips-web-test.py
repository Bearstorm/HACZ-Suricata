import runpy
import html
import subprocess
import unittest
web=runpy.run_path("/web-v013.py")
panel=web["ips_panel"]
runtime_panel=web["ips_runtime_panel"]
def t(en,sk): return en
def escape(value): return html.escape(str(value if value is not None else '—'),quote=True)
class PanelTests(unittest.TestCase):
    def test_inventory(self):
        self.assertIn("1500",panel(t,escape,lambda:{"eth0":{"physical":True,"mtu":1500}}))
        self.assertIn("&lt;test&gt;",panel(t,escape,lambda:{"<test>":{"physical":True,"mtu":1500}}))
        self.assertIn("No physical",panel(t,escape,lambda:{}))
    def test_errors(self):
        for error,expected in [(OSError(),"files unavailable"),(subprocess.TimeoutExpired("ip",10),"timed out"),(subprocess.CalledProcessError(1,"ip"),"query failed"),(ValueError(),"Invalid inventory")]:
            def fail(): raise error
            self.assertIn(expected,panel(t,escape,fail))
    def test_packaged_reader(self):
        self.assertIn("No physical",panel(t,escape))
    def test_runtime_panel(self):
        result=runtime_panel(t,escape,lambda:{"reason":"<test>","ready":True,"activation_available":True})
        self.assertIn("activation unavailable",result)
        self.assertIn("&lt;test&gt;",result)
        self.assertIn("not physical bypass",result)
        self.assertNotIn("<button",result)
    def test_runtime_error(self):
        def fail(): raise OSError("private")
        result=runtime_panel(t,escape,fail)
        self.assertIn("unknown",result)
        self.assertNotIn("private",result)
if __name__=="__main__": unittest.main()
