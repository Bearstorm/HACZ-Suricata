import runpy
import tempfile
import unittest
from pathlib import Path
import subprocess
from unittest.mock import Mock
module=runpy.run_path(str(Path(__file__).with_name("ips-start-validation.py")))
validate=module["validate"]
matches=module["matches"]
class ValidationTests(unittest.TestCase):
    def setUp(self):
        tmp=tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.config=Path(tmp.name)/"config.yaml"
        self.rules=Path(tmp.name)/"candidate.rules"
        self.config.write_text("config")
        self.rules.write_text("rules")
    def test_receipt(self):
        runner=Mock()
        receipt=validate(self.config,self.rules,runner)
        self.assertTrue(matches(self.config,self.rules,receipt))
        self.assertTrue(runner.call_args.kwargs["check"])
        self.assertIn("-T",runner.call_args.args[0])
        self.rules.write_text("changed")
        self.assertFalse(matches(self.config,self.rules,receipt))
    def test_changed_during_validation(self):
        def runner(*args,**kwargs): self.config.write_text("changed")
        with self.assertRaises(RuntimeError): validate(self.config,self.rules,runner)
    def test_failed_validation(self):
        with self.assertRaises(subprocess.CalledProcessError):
            validate(self.config,self.rules,Mock(side_effect=subprocess.CalledProcessError(1,"suricata")))
    def test_missing(self):
        self.rules.unlink()
        with self.assertRaises(FileNotFoundError): validate(self.config,self.rules,Mock())
if __name__=="__main__": unittest.main()
