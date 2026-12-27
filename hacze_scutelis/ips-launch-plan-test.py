import runpy
import unittest
from pathlib import Path
plan=runpy.run_path(str(Path(__file__).with_name("ips-launch-plan.py")))["plan"]
class PlanTests(unittest.TestCase):
    def test_denied(self):
        with self.assertRaises(ValueError): plan({}, {})
    def test_candidate(self):
        item={k:True for k in ("physical","carrier","dedicated","no_addresses","no_routes","no_master","offloads_verified")}
        item["mtu"]=1500
        result=plan({"mode":"ips","confirm_inline":True,"inline_a":"a","inline_b":"b"},{"a":item,"b":item})
        self.assertIn('copy-iface: "b"',result["config_fragment"])
        self.assertTrue(result["requires_full_config_validation"])
        self.assertFalse(result["activation_available"])
if __name__=="__main__": unittest.main()
