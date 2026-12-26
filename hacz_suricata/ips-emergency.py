"""Emergency rule deactivation for a running inline engine, not a physical bypass."""
import json
import runpy
import subprocess
from pathlib import Path
stage=runpy.run_path(str(Path(__file__).with_name("ips-rule-stage.py")))["stage"]

def deactivate(source, config, candidate, socket):
    stage(source, [], config, candidate)
    response=subprocess.check_output(["suricatasc","-c","reload-rules",str(socket)],text=True,timeout=180)
    if json.loads(response).get("return")!="OK":
        raise RuntimeError("Reload not confirmed; active policy unknown")
    return "alert_rules_reloaded"

if __name__=="__main__":
    import sys
    if len(sys.argv)!=5: raise SystemExit("source config candidate socket required")
    print(deactivate(*sys.argv[1:]))
