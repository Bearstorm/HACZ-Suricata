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
class CoordinatorTests(unittest.TestCase):
    def test_refuses_unverified_before_writing(self):
        from unittest.mock import Mock
        import tempfile
        Runtime=runpy.run_path(str(Path(__file__).with_name("ips-runtime.py")))["Runtime"]
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp)
            process=Mock()
            process.status.return_value={"state":"stopped"}
            process.recovery_required.return_value=False
            runtime=Runtime(process,lambda:{"mode":"ips","confirm_inline":True,"inline_a":"a","inline_b":"b"},lambda:{},root/"runtime",root/"source",root/"base",storage_ok=lambda:True,selftest_ok=lambda:True)
            with self.assertRaises(RuntimeError): runtime.start()
            process.start_candidate.assert_not_called()
            self.assertFalse((root/"runtime").exists())
    def test_refuses_storage_before_writing(self):
        from unittest.mock import Mock
        import tempfile
        Runtime=runpy.run_path(str(Path(__file__).with_name("ips-runtime.py")))["Runtime"]
        item={k:True for k in ("physical","carrier","dedicated","no_addresses","no_routes","no_master","offloads_verified")}
        item["mtu"]=1500
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp)
            process=Mock()
            process.status.return_value={"state":"stopped"}
            process.recovery_required.return_value=False
            runtime=Runtime(process,lambda:{"mode":"ips","confirm_inline":True,"inline_a":"a","inline_b":"b"},lambda:{"a":item,"b":item},root/"runtime",root/"source",root/"base",storage_ok=lambda:False,selftest_ok=lambda:True)
            with self.assertRaises(RuntimeError): runtime.start()
            process.start_candidate.assert_not_called()
            self.assertFalse((root/"runtime").exists())
    def test_candidate_launch_and_readiness(self):
        import tempfile
        from unittest.mock import Mock
        Runtime=runpy.run_path(str(Path(__file__).with_name("ips-runtime.py")))["Runtime"]
        item={k:True for k in ("physical","carrier","dedicated","no_addresses","no_routes","no_master","offloads_verified")}
        item["mtu"]=1500
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp)
            (root/"source").write_text('drop icmp any any -> any any (msg:"Test"; sid:12345; rev:1;)\n')
            (root/"base").write_text("{}\n")
            process=Mock()
            process.status.return_value={"state":"stopped"}
            process.recovery_required.return_value=False
            process.start_candidate.side_effect=lambda *args,**kwargs: kwargs["build_candidate"]()
            wait=Mock()
            runtime=Runtime(process,lambda:{"mode":"ips","confirm_inline":True,"inline_a":"a","inline_b":"b"},lambda:{"a":item,"b":item},root/"runtime",root/"source",root/"base",storage_ok=lambda:True,selftest_ok=lambda:True,wait=wait)
            runtime.start()
            self.assertTrue(runtime.rules.read_text().startswith("alert "))
            self.assertTrue(runtime.snapshot.read_text().startswith("drop "))
            process.start_candidate.assert_called_once()
            wait.assert_called_once()
            wait.side_effect=TimeoutError("not ready")
            with self.assertRaises(TimeoutError): runtime.start()
            process.stop.assert_called_once()

if __name__=="__main__": unittest.main()
