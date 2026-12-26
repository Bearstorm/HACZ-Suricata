import runpy
import unittest
from pathlib import Path
render=runpy.run_path(str(Path(__file__).with_name("ips-inline-config.py")))["render"]
class Config(unittest.TestCase):
    def test_pair(self):
        s=render("eth1","eth2")
        self.assertIn('interface: "eth1"',s)
        self.assertIn('copy-iface: "eth2"',s)
        self.assertEqual(s.count("copy-mode: ips"),2)
        self.assertIn("inline: yes",s)
    def test_invalid(self):
        for a,b in [("eth1","eth1"),("eth1\nfoo","eth2"),("", "eth2"),(None,"eth2")]:
            with self.assertRaises(ValueError):
                render(a,b)
if __name__=="__main__":
    unittest.main()
