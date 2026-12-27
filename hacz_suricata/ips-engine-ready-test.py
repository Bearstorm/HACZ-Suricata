import runpy
import subprocess
import unittest
from pathlib import Path
from unittest.mock import Mock
wait_ready=runpy.run_path(str(Path(__file__).with_name("ips-engine-ready.py")))["wait_ready"]

class ReadinessTests(unittest.TestCase):
    def setUp(self):
        self.now=0
        self.status=Mock(return_value={"state":"running"})
    def clock(self): return self.now
    def sleep(self, seconds): self.now+=seconds
    def check(self,runner):
        return wait_ready(self.status,"/tmp/test.sock",runner=runner,timeout=1,interval=.25,clock=self.clock,sleep=self.sleep)
    def test_ready(self):
        runner=Mock(return_value=Mock(stdout='{"return":"OK","message":1}'))
        self.assertTrue(self.check(runner))
        self.assertEqual(runner.call_args.args[0],["suricatasc","-c","uptime","/tmp/test.sock"])
    def test_retry(self):
        runner=Mock(side_effect=[OSError(),Mock(stdout="invalid"),Mock(stdout='{"return":"OK"}')])
        self.assertTrue(self.check(runner))
        self.assertEqual(runner.call_count,3)
    def test_timeout(self):
        with self.assertRaises(TimeoutError): self.check(Mock(return_value=Mock(stdout='{"return":"NOK"}')))
    def test_exit(self):
        self.status.return_value={"state":"exited"}
        runner=Mock()
        with self.assertRaises(RuntimeError): self.check(runner)
        runner.assert_not_called()
    def test_exit_during_probe(self):
        self.status.side_effect=[{"state":"running"},{"state":"exited"},{"state":"exited"}]
        with self.assertRaises(RuntimeError): self.check(Mock(return_value=Mock(stdout='{"return":"OK"}')))
if __name__=="__main__": unittest.main()
