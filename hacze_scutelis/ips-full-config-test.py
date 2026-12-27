import runpy
import unittest
from pathlib import Path
import yaml
build=runpy.run_path("/opt/hacze_scutelis/ips/ips-full-config.py")["build"]
class ConfigTests(unittest.TestCase):
    def test_preserve(self):
        base={"stream":{"memcap":"64mb","inline":"auto"},"other":42}
        result=yaml.safe_load(build(base,"a","b",Path("/tmp/lab"),"candidate.rules"))
        self.assertEqual(result["stream"],{"memcap":"64mb","inline":True})
        self.assertEqual(result["other"],42)
        self.assertEqual(result["rule-files"],["candidate.rules"])
        self.assertEqual(base["stream"]["inline"],"auto")
    def test_paths(self):
        for name in ("../a.rules","/a.rules",".hidden.rules","a"):
            with self.assertRaises(ValueError): build({},"a","b",Path("/tmp/lab"),name)
if __name__=="__main__": unittest.main()
