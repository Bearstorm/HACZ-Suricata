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
    def test_duplicate_content_type(self):
        self.headers["Content-Type"]="application/json"
        self.assertEqual(self.call(),415)
        self.control.execute.assert_not_called()

    def test_controller_errors(self):
        for error,status in ((PermissionError(),403),(RuntimeError(),409),(OSError(),503)):
            self.control.execute.side_effect=error
            self.assertEqual(self.call(),status)
    def test_reviewed_policy_endpoint(self):
        handle_approvals=runpy.run_path(str(Path(__file__).with_name("ips-http-adapter.py")))["handle_approvals"]
        rule=b"123:"+b"a"*64
        args=dict(method="POST",peer="172.30.32.2",headers=self.headers,body=b"confirm=apply&csrf=test&rule="+rule,expected_csrf="test",trusted_supervisor=True)
        for changes,status in (({"trusted_supervisor":False},403),({"peer":"127.0.0.1"},403),({"body":b"confirm=apply&csrf=wrong"},403),({"body":args["body"]+b"&rule="+rule},400),({"body":b"confirm=apply&csrf=test&rule=123:bad"},400)):
            self.assertEqual(handle_approvals(self.control,**dict(args,**changes)),status)
        self.assertEqual(handle_approvals(self.control,**dict(args,body=b"confirm=apply&csrf=test&rule=4294967296:"+b"a"*64)),400)
        self.headers["Content-Type"]="application/json"
        self.assertEqual(handle_approvals(self.control,**args),415)
        del self.headers["Content-Type"]
        self.headers["Content-Type"]="application/x-www-form-urlencoded"
        self.control.apply_approvals.assert_not_called()
        self.assertEqual(handle_approvals(self.control,**args),204)
        self.control.apply_approvals.assert_called_once_with({123:"a"*64})
        self.control.reset_mock()
        self.assertEqual(handle_approvals(self.control,**args,require_revision=True),400)
        self.control.apply_approvals.assert_not_called()
        revision="b"*32
        self.assertEqual(handle_approvals(self.control,**dict(args,body=args["body"]+b"&revision="+revision.encode()),require_revision=True),204)
        self.control.apply_approvals.assert_called_once_with({123:"a"*64},expected_revision=revision)

if __name__=="__main__": unittest.main()
