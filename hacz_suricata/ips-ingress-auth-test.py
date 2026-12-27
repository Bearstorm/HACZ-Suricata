import runpy
import unittest
from email.message import Message
from pathlib import Path
principal=runpy.run_path(str(Path(__file__).with_name("ips-ingress-auth.py")))["principal"]
class IngressTests(unittest.TestCase):
    def headers(self,group="system-admin"):
        h=Message()
        h["X-Remote-User-Id"]="a"*32
        h["X-Remote-User-Groups"]=group
        return h
    def check(self,h,peer="172.30.32.2",trusted=True):
        return principal(peer,h,trusted_supervisor=trusted)
    def test_admin(self):
        self.assertTrue(self.check(self.headers("system-users, system-admin"))["admin"])
    def test_non_admin(self):
        for group in ("system-users","system-admin-extra"):
            self.assertFalse(self.check(self.headers(group))["admin"])
    def test_disabled_default(self):
        self.assertIsNone(principal("172.30.32.2",self.headers()))
    def test_untrusted_peer(self):
        h=self.headers()
        h["X-Forwarded-For"]="172.30.32.2"
        self.assertIsNone(self.check(h,peer="127.0.0.1"))
    def test_missing_and_duplicate(self):
        self.assertIsNone(self.check(Message()))
        for name,value in (("X-Remote-User-Id","b"*32),("X-Remote-User-Groups","system-users")):
            h=self.headers()
            h[name]=value
            self.assertIsNone(self.check(h))
    def test_malformed(self):
        for value in ("","system-admin,","system-admin;system-users"):
            self.assertIsNone(self.check(self.headers(value)))
        h=self.headers()
        h.replace_header("X-Remote-User-Id","invalid")
        self.assertIsNone(self.check(h))
if __name__=="__main__": unittest.main()
