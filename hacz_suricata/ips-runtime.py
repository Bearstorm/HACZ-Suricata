"""Read-only runtime readiness; never starts an inline engine."""
import json
import runpy
import subprocess
from pathlib import Path
HERE=Path(__file__).parent
check=runpy.run_path(str(HERE/"ips-preflight.py"))["check"]
inventory=runpy.run_path(str(HERE/"ips-inventory.py"))["inventory"]

def readiness(options, reader=None):
    if not isinstance(options, dict):
        return {"ready":False,"reason":"invalid_options","activation_available":False}
    if options.get("mode")!="ips":
        return {"ready":False,"reason":"ips_not_requested","activation_available":False}
    try:
        devices=(reader or inventory)()
        ready,reason=check(options,devices)
        return {"ready":False,"preflight_passed":ready,"reason":reason if not ready else "runtime_activation_not_implemented","activation_available":False}
    except (OSError,ValueError,TypeError,KeyError,RuntimeError,AttributeError,subprocess.SubprocessError):
        return {"ready":False,"reason":"inventory_failed","activation_available":False}

if __name__=="__main__":
    try:
        options=json.loads(Path("/data/options.json").read_text())
    except (OSError,ValueError):
        options=None
    print(json.dumps(readiness(options)))
