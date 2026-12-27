import runpy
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

if __name__=="__main__": unittest.main()
