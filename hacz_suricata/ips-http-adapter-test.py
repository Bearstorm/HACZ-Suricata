import runpy
import unittest
from email.message import Message
from pathlib import Path
from unittest.mock import Mock
handle=runpy.run_path(str(Path(__file__).with_name("ips-http-adapter.py")))["handle"]
class AdapterTests(unittest.TestCase):
    def setUp(self):
        self.control=Mock()
        self.headers=Message()
        self.headers["Content-Type"]="application/x-www-form-urlencoded"
        self.headers["X-Remote-User-Id"]="a"*32
        self.headers["X-Remote-User-Groups"]="system-admin"
    def call(self,**changes):
        args=dict(method="POST",peer="172.30.32.2",headers=self.headers,body=b"action=stop&confirm=stop&csrf=test",expected_csrf="test",trusted_supervisor=True)
        args.update(changes)
        return handle(self.control,**args)
    def test_allowed(self):
        self.assertEqual(self.call(),204)
        self.control.execute.assert_called_once_with("stop")
    def test_reject_malformed(self):
        for body in (b"",b"x"*1025,b"action=stop&confirm=stop&csrf=test&csrf=test",b"action=stop&confirm=stop&csrf=%FF",b"action=stop&csrf=test",b"action=stop&confirm=start&csrf=test"):
            with self.subTest(body=body):
                self.assertEqual(self.call(body=body),400)
        self.control.execute.assert_not_called()
    def test_permission(self):
        self.assertEqual(self.call(trusted_supervisor=False),403)
        self.assertEqual(self.call(peer="127.0.0.1"),403)
        self.assertEqual(self.call(body=b"action=stop&confirm=stop&csrf=wrong"),403)
        self.control.execute.assert_not_called()
    def test_method_and_media(self):
        self.assertEqual(self.call(method="GET"),405)
        self.headers.replace_header("Content-Type","application/json")
        self.assertEqual(self.call(),415)
        self.control.execute.assert_not_called()
    def test_controller_errors(self):
        for error,status in ((PermissionError(),403),(RuntimeError(),409),(OSError(),503)):
            self.control.execute.side_effect=error
            self.assertEqual(self.call(),status)
if __name__=="__main__": unittest.main()
