import runpy
import unittest
from pathlib import Path
from email.message import Message
from unittest.mock import Mock
dispatch=runpy.run_path(str(Path(__file__).with_name("ips-http-dispatch.py")))["dispatch"]
class DispatchTests(unittest.TestCase):
    def setUp(self):
        self.control=Mock()
        self.headers=Message()
        self.headers["X-Remote-User-Id"]="a"*32
        self.headers["X-Remote-User-Groups"]="system-admin"
    def call(self,**changes):
        args=dict(method="POST",peer="172.30.32.2",headers=self.headers,csrf="test",expected_csrf="test",form={"action":"stop","confirm":"stop"},trusted_supervisor=True)
        args.update(changes)
        return dispatch(self.control,**args)
    def test_allowed(self):
        self.assertEqual(self.call(),self.control.execute.return_value)
        self.control.execute.assert_called_once_with("stop")
    def test_denial_never_dispatches(self):
        for changes in ({"trusted_supervisor":False},{"peer":"127.0.0.1"},{"csrf":"bad"},{"method":"GET"},{"headers":Message()}):
            with self.subTest(changes=changes):
                with self.assertRaises(PermissionError): self.call(**changes)
        self.control.execute.assert_not_called()
    def test_invalid_confirmation(self):
        with self.assertRaises(ValueError): self.call(form={"action":"stop","confirm":"start"})
        self.control.execute.assert_not_called()
    def test_non_admin(self):
        self.headers.replace_header("X-Remote-User-Groups","system-users")
        with self.assertRaises(PermissionError): self.call()
        self.control.execute.assert_not_called()
if __name__=="__main__": unittest.main()
