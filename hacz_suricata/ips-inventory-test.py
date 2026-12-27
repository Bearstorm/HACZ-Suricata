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
    def test_selected_offloads(self):
        from unittest.mock import Mock
        verify=runpy.run_path(str(Path(__file__).with_name("ips-inventory.py")))["verified_inventory"]
        opts={"mode":"ips","confirm_inline":True,"inline_a":"a","inline_b":"b"}
        def reader():
            return {n:dict(physical=True,carrier=True,no_addresses=True,no_routes=True,no_master=True,dedicated=False,offloads_verified=False) for n in ("a","b","management")}
        runner=Mock()
        runner.return_value.stdout="\n".join(k+": off" for k in ("generic-receive-offload","generic-segmentation-offload","tcp-segmentation-offload","tx-checksumming","large-receive-offload"))
        result=verify(opts,reader=reader,runner=runner)
        self.assertTrue(result["a"]["offloads_verified"])
        self.assertTrue(result["b"]["dedicated"])
        self.assertFalse(result["management"]["dedicated"])
        runner.return_value.stdout="generic-receive-offload: on"
        self.assertFalse(verify(opts,reader=reader,runner=runner)["a"]["offloads_verified"])
    def test_missing_addresses_and_stacked_interfaces(self):
        with tempfile.TemporaryDirectory() as d:
            root=Path(d)
            (root/"eth0"/"device").mkdir(parents=True)
            (root/"eth0"/"upper_vlan").mkdir()
            def reader(*args):
                if args[0]=="link": return [{"ifname":"eth0","link_type":"ether","flags":["LOWER_UP"],"mtu":1500}]
                return []
            result=inventory(reader,root)["eth0"]
            self.assertFalse(result["no_addresses"])
            self.assertFalse(result["no_master"])
if __name__=="__main__": unittest.main()
