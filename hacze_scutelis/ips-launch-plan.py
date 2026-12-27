"""Offline launch planning only. Does not execute commands or modify networking."""
import runpy
from pathlib import Path
HERE=Path(__file__).parent
check=runpy.run_path(str(HERE/"ips-preflight.py"))["check"]
render=runpy.run_path(str(HERE/"ips-inline-config.py"))["render"]
def plan(options, inventory):
    ready,reason=check(options,inventory)
    if not ready:
        raise ValueError(reason)
    return {"config_fragment":render(options["inline_a"],options["inline_b"]),"requires_full_config_validation":True,"activation_available":False}
