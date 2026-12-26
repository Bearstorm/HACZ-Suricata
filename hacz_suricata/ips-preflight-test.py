import runpy
import unittest
from pathlib import Path
check = runpy.run_path(str(Path(__file__).with_name("ips-preflight.py")))["check"]
class Safety(unittest.TestCase):
    def setUp(self):
        self.opts = dict(mode="ips", confirm_inline=True, inline_a="eth1", inline_b="eth2")
        self.inventory = {n: dict.fromkeys(("physical","carrier","dedicated","no_addresses","no_routes","no_master","offloads_verified"), True) for n in ("eth1","eth2")}
        for item in self.inventory.values(): item["mtu"]=1500
    def test_mtu(self):
        self.inventory["eth2"]["mtu"]=9000
        self.assertFalse(check(self.opts,self.inventory)[0])
        self.inventory["eth2"].pop("mtu")
        self.assertFalse(check(self.opts,self.inventory)[0])
    def test_valid(self):
        self.assertTrue(check(self.opts,self.inventory)[0])
    def test_missing_inventory(self):
        self.assertFalse(check(self.opts,{})[0])
    def test_same_interface(self):
        self.opts["inline_b"]="eth1"
        self.assertFalse(check(self.opts,self.inventory)[0])
    def test_each_gate(self):
        for n in self.inventory:
            for k in self.inventory[n]:
                if k=="mtu": continue
                with self.subTest(n=n,k=k):
                    self.inventory[n][k]=False
                    self.assertFalse(check(self.opts,self.inventory)[0])
                    self.inventory[n][k]=True
    def test_confirmation(self):
        self.opts["confirm_inline"]=False
        self.assertFalse(check(self.opts,self.inventory)[0])
    def test_ids(self):
        self.opts["mode"]="ids"
        self.assertFalse(check(self.opts,self.inventory)[0])
if __name__=="__main__":
    unittest.main()
