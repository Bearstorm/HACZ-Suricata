import runpy
import tempfile
import unittest
from pathlib import Path
inventory=runpy.run_path(str(Path(__file__).with_name("ips-inventory.py")))["inventory"]
class InventoryTests(unittest.TestCase):
    def test_inventory(self):
        with tempfile.TemporaryDirectory() as d:
            root=Path(d)
            (root/"eth0"/"device").mkdir(parents=True)
            def reader(*args):
                if args[0]=="link": return [{"ifname":"eth0","link_type":"ether","flags":["LOWER_UP"],"mtu":1500}]
                if args[0]=="address": return [{"ifname":"eth0","addr_info":[{"local":"192.0.2.1"}]}]
                if args[0]=="-4": return [{"nexthops":[{"dev":"eth0"}]}]
                return []
            i=inventory(reader,root)["eth0"]
            self.assertTrue(i["physical"])
            self.assertTrue(i["carrier"])
            self.assertFalse(i["no_addresses"])
            self.assertFalse(i["no_routes"])
            self.assertFalse(i["dedicated"])
            self.assertFalse(i["offloads_verified"])
if __name__=="__main__": unittest.main()
