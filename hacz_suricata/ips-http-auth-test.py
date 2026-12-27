import runpy
import unittest
from pathlib import Path
authorize=runpy.run_path(str(Path(__file__).with_name("ips-http-auth.py")))["authorize"]
class AuthorizationTests(unittest.TestCase):
    def check(self,**changes):
        args=dict(method="POST",peer_trusted=True,principal={"verified":True,"admin":True,"id":"test"},csrf="secret",expected_csrf="secret",form={"action":"stop","confirm":"stop"})
        args.update(changes)
        return authorize(**args)
    def test_allowed(self):
        for action in ("start","stop","deactivate","acknowledge"):
            self.assertEqual(self.check(form={"action":action,"confirm":action}),action)
    def test_denied(self):
        for change in ({"method":"GET"},{"peer_trusted":False},{"principal":None},{"principal":{"admin":True}},{"principal":{"verified":True,"admin":False,"id":"test"}},{"principal":{"verified":True,"admin":True,"id":""}},{"csrf":"wrong"},{"csrf":"ž"},{"csrf":"","expected_csrf":""}):
            with self.subTest(change=change):
                with self.assertRaises(PermissionError): self.check(**change)
    def test_invalid_form(self):
        for form in ({"action":"stop"},{"action":"stop","confirm":"start"},{"action":"restart","confirm":"restart"},{"action":"stop","confirm":"stop","cmd":"test"},{"action":["stop"],"confirm":"stop"}):
            with self.subTest(form=form):
                with self.assertRaises(ValueError): self.check(form=form)
if __name__=="__main__": unittest.main()
