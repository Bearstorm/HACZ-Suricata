import os
import runpy
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
module=Path(__file__).with_name("ips-owner.py")
Ownership=runpy.run_path(str(module))["Ownership"]

class OwnershipTests(unittest.TestCase):
    def setUp(self):
        tmp=tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.path=Path(tmp.name)/"owner.lock"

    def test_exclusive(self):
        with Ownership(self.path):
            with self.assertRaises(BlockingIOError):
                Ownership(self.path).acquire()
        with Ownership(self.path):
            self.assertTrue(self.path.is_file())

    def test_cross_process(self):
        code="import runpy,sys; o=runpy.run_path(sys.argv[1])['Ownership'](sys.argv[2]); o.acquire(); o.release()"
        with Ownership(self.path):
            result=subprocess.run([sys.executable,"-c",code,str(module),str(self.path)],capture_output=True,timeout=10)
            self.assertNotEqual(result.returncode,0)
            self.assertIn(b"BlockingIOError",result.stderr)
        subprocess.run([sys.executable,"-c",code,str(module),str(self.path)],check=True,timeout=10)

    def test_symlink_refused(self):
        target=self.path.with_name("target")
        target.write_text("unchanged")
        self.path.symlink_to(target)
        with self.assertRaises(OSError):
            Ownership(self.path).acquire()
        self.assertEqual(target.read_text(),"unchanged")

    def test_unsafe_permissions(self):
        self.path.touch()
        self.path.chmod(0o666)
        with self.assertRaises(RuntimeError):
            Ownership(self.path).acquire()

    def test_double_acquire(self):
        owner=Ownership(self.path)
        with owner:
            with self.assertRaises(RuntimeError):
                owner.acquire()
        owner.release()

if __name__=="__main__": unittest.main()
