"""Read-only inventory. Dedication and offload approval are never inferred."""
import json
import subprocess
from pathlib import Path

def inventory():
    def ip(*args):
        return json.loads(subprocess.check_output(["ip","-j",*args],text=True,timeout=10))
    links=ip("link","show")
    addresses=ip("address","show")
    routes=ip("-4","route","show","table","all")+ip("-6","route","show","table","all")
    result={}
    for link in links:
        name=link["ifname"]
        p=Path("/sys/class/net")/name
        result[name]={
            "physical":(p/"device").exists() and link.get("link_type")=="ether",
            "carrier": "LOWER_UP" in link.get("flags",[]),
            "no_addresses":not any(a.get("addr_info") for a in addresses if a.get("ifname")==name),
            "no_routes":not any(r.get("dev")==name or any(n.get("dev")==name for n in r.get("nexthops",[])) for r in routes),
            "no_master":not link.get("master") and not (p/"master").exists(),
            "dedicated":False,
            "offloads_verified":False,
            "mtu":link.get("mtu"),
        }
    return result

if __name__=="__main__":
    print(json.dumps(inventory(),indent=2))
