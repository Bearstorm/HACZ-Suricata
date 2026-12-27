import runpy
import tempfile
import subprocess
from unittest.mock import Mock
import sys
import unittest
from pathlib import Path
Controller=runpy.run_path(str(Path(__file__).with_name("ips-process.py")))["ProcessController"]

class ProcessTests(unittest.TestCase):
    def setUp(self):
        self.controller=Controller()
        self.addCleanup(self.controller.stop)
    def test_refusal(self):
        with self.assertRaises(ValueError):
            self.controller.start([sys.executable,"-c","pass"])
        self.assertEqual(self.controller.status()["state"],"stopped")
    def test_lifecycle(self):
        argv=[sys.executable,"-c","import time; time.sleep(60)"]
        self.assertEqual(self.controller.start(argv,validated=True)["state"],"running")
        with self.assertRaises(RuntimeError):
            self.controller.start(argv,validated=True)
        self.assertEqual(self.controller.stop()["state"],"exited")
        self.assertEqual(self.controller.stop()["state"],"exited")
        self.assertEqual(self.controller.start(argv,validated=True)["state"],"running")
    def test_spawn_failure(self):
        with self.assertRaises(OSError):
            self.controller.start(["/nonexistent-hacz-test-binary"],validated=True)
        self.assertEqual(self.controller.status()["state"],"stopped")

    def test_timeout_escalation(self):
        child=Mock()
        child.poll.side_effect=[None,None,-9]
        child.wait.side_effect=[subprocess.TimeoutExpired("test",1),-9]
        controller=Controller(spawn=Mock(return_value=child))
        self.assertEqual(controller.start(["test"],validated=True)["state"],"running")
        self.assertEqual(controller.stop(timeout=1),{"state":"exited","exit_code":-9})
        child.terminate.assert_called_once_with()
        child.kill.assert_called_once_with()

    def test_immediate_exit(self):
        child=Mock()
        child.poll.return_value=7
        controller=Controller(spawn=Mock(return_value=child))
        self.assertEqual(controller.start(["test"],validated=True),{"state":"exited","exit_code":7})
        controller.stop()
        child.terminate.assert_not_called()
        child.kill.assert_not_called()

    def test_invalid_argv(self):
        for argv in (None, "test", [], [""], [42]):
            with self.subTest(argv=argv):
                with self.assertRaises(ValueError):
                    self.controller.start(argv,validated=True)
                self.assertEqual(self.controller.status()["state"],"stopped")

    def test_controller_ownership(self):
        with tempfile.TemporaryDirectory() as tmp:
            lock=Path(tmp)/"owner.lock"
            first=Controller(lock_path=lock)
            second=Controller(lock_path=lock)
            argv=[sys.executable,"-c","import time; time.sleep(60)"]
            try:
                first.start(argv,validated=True)
                with self.assertRaises(BlockingIOError):
                    second.start(argv,validated=True)
                first.stop()
                self.assertEqual(second.start(argv,validated=True)["state"],"running")
            finally:
                first.stop()
                second.stop()

    def test_lock_released_after_spawn_failure(self):
        with tempfile.TemporaryDirectory() as tmp:
            lock=Path(tmp)/"owner.lock"
            first=Controller(lock_path=lock)
            with self.assertRaises(OSError):
                first.start(["/nonexistent-hacz-test-binary"],validated=True)
            second=Controller(lock_path=lock)
            try:
                second.start([sys.executable,"-c","import time; time.sleep(60)"],validated=True)
            finally:
                second.stop()

if __name__=="__main__": unittest.main()
