import runpy
import subprocess
import unittest
from pathlib import Path
readiness=runpy.run_path(str(Path(__file__).with_name("ips-runtime.py")))["readiness"]
class RuntimeTests(unittest.TestCase):
    def test_default(self):
        def fail(): raise AssertionError("Unexpected network query")
        self.assertEqual(readiness({},fail)["reason"],"ips_not_requested")
    def test_unverified(self):
        result=readiness({"mode":"ips","confirm_inline":True,"inline_a":"a","inline_b":"b"},lambda:{})
        self.assertFalse(result["ready"])
        self.assertFalse(result["activation_available"])
    def test_verified_still_disabled(self):
        item={k:True for k in ("physical","carrier","dedicated","no_addresses","no_routes","no_master","offloads_verified")}
        item["mtu"]=1500
        result=readiness({"mode":"ips","confirm_inline":True,"inline_a":"a","inline_b":"b"},lambda:{"a":item,"b":item})
        self.assertTrue(result["preflight_passed"])
        self.assertFalse(result["ready"])
        self.assertFalse(result["activation_available"])
    def test_invalid_options(self):
        for value in (None, [], "ips", 42):
            with self.subTest(value=value):
                self.assertEqual(readiness(value)["reason"],"invalid_options")
    def test_inventory_errors(self):
        for error in (subprocess.TimeoutExpired("ip",1), subprocess.CalledProcessError(1,"ip"), OSError("failed"), ValueError("invalid JSON")):
            def reader(): raise error
            with self.subTest(error=error):
                result=readiness({"mode":"ips"},reader)
                self.assertEqual(result["reason"],"inventory_failed")
                self.assertFalse(result["ready"])
                self.assertFalse(result["activation_available"])
if __name__=="__main__": unittest.main()
