"""Experimental IPS preflight; never changes host networking or starts capture."""
import json
import re
import runpy
from pathlib import Path

def check(options, inventory):
    """Inventory must come from verified host network inspection.
    Missing information is a refusal, not permission to proceed.
    """
    if options.get("mode") != "ips":
        return False, "ips_not_requested"
    if options.get("confirm_inline") is not True:
        return False, "inline_confirmation_required"
    a, b = options.get("inline_a"), options.get("inline_b")
    if not all(isinstance(n, str) and re.fullmatch(r"[A-Za-z0-9_.-]{1,15}", n) for n in (a,b)) or a == b:
        return False, "invalid_interface_pair"
    for n in (a,b):
        item = inventory.get(n, {})
        for key in ("physical", "carrier", "dedicated", "no_addresses", "no_routes", "no_master", "offloads_verified"):
            if item.get(key) is not True:
                return False, n + ":" + key + "_not_verified"
    mtu_a, mtu_b = inventory[a].get("mtu"), inventory[b].get("mtu")
    if type(mtu_a) is not int or type(mtu_b) is not int or mtu_a < 68 or mtu_a != mtu_b:
        return False, "mtu_missing_or_mismatch"
    return True, "preflight_passed"

if __name__ == "__main__":
    # Read-only diagnostics; dedication and offloads remain unverified.
    try:
        inventory = runpy.run_path(str(Path(__file__).with_name("ips-inventory.py")))["inventory"]()
        print(json.dumps({"ready": False, "reason": "manual_verification_required", "inventory": inventory}))
    except Exception:
        print(json.dumps({"ready": False, "reason": "inventory_failed"}))
