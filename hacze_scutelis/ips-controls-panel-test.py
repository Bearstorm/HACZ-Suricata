import runpy
import unittest
from pathlib import Path
render=runpy.run_path(str(Path(__file__).with_name("ips-controls-panel.py")))["render"]
class PanelTests(unittest.TestCase):
    def panel(self,state="stopped",recovery=False,**changes):
        args=dict(status={"process":{"state":state},"recovery_required":recovery,"activation_available":True},principal={"verified":True,"admin":True,"id":"test"},csrf='test"<&',enabled=True,deactivate_available=True)
        args.update(changes)
        return render(**args)
    def test_default_and_nonadmin(self):
        for changes in ({"enabled":False},{"principal":None},{"principal":{"verified":True,"admin":False,"id":"test"}},{"csrf":""}):
            self.assertNotIn("<button",self.panel(**changes))
    def test_start(self):
        result=self.panel()
        self.assertIn('name="action" value="start"',result)
        self.assertIn('name="confirm" value="start" required',result)
        self.assertIn("test&quot;&lt;&amp;",result)
        self.assertNotIn('value="stop"',result)
    def test_running(self):
        result=self.panel("running")
        self.assertIn('value="stop"',result)
        self.assertIn('value="deactivate"',result)
        self.assertNotIn('value="start"',result)
        self.assertIn("nie je fyzický bypass",result)
        self.assertNotIn('value="deactivate"',self.panel("running",deactivate_available=False))
    def test_recovery(self):
        result=self.panel("exited",True)
        self.assertIn('value="acknowledge"',result)
        self.assertNotIn('value="start"',result)
    def test_unknown(self):
        for status in (None,{},{"process":{"state":"unknown"},"recovery_required":False},{"process":{"state":"stopped"},"recovery_required":None}):
            self.assertNotIn("<button",self.panel(status=status))
if __name__=="__main__": unittest.main()
