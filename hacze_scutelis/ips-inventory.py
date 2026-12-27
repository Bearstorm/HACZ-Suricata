"""Read-only inventory. Dedication and offload approval are never inferred."""
import json
import re
import subprocess
from pathlib import Path

def inventory(ip_reader=None, sys_root=Path("/sys/class/net")):
    def ip(*args):
        return json.loads(subprocess.check_output(["ip","-j",*args],text=True,timeout=10))
    ip = ip_reader or ip
    links=ip("link","show")
    addresses=ip("address","show")
    routes=ip("-4","route","show","table","all")+ip("-6","route","show","table","all")
    result={}
    for link in links:
        name=link["ifname"]
        p=sys_root/name
        result[name]={
            "physical":(p/"device").exists() and link.get("link_type")=="ether",
            "carrier": "LOWER_UP" in link.get("flags",[]),
            "no_addresses":any(a.get("ifname")==name and isinstance(a.get("addr_info"),list) for a in addresses) and not any(a.get("addr_info") for a in addresses if a.get("ifname")==name),
            "no_routes":not any(r.get("dev")==name or any(n.get("dev")==name for n in r.get("nexthops",[])) for r in routes),
            "no_master":not link.get("master") and not (p/"master").exists() and not any(p.glob("upper_*")) and not any(p.glob("lower_*")),
            "dedicated":False,
            "offloads_verified":False,
            "mtu":link.get("mtu"),
        }
    return result

def verified_inventory(options, *, reader=inventory, runner=subprocess.run):
    """Combine explicit operator dedication with live, read-only offload checks."""
    devices=reader()
    if options.get("mode")!="ips" or options.get("confirm_inline") is not True:
        return devices
    names=(options.get("inline_a"),options.get("inline_b"))
    if not all(isinstance(n,str) and re.fullmatch(r"[A-Za-z0-9_.-]{1,15}",n) and not n.startswith("-") for n in names) or names[0]==names[1]:
        return devices
    required={"generic-receive-offload","generic-segmentation-offload","tcp-segmentation-offload","tx-checksumming","large-receive-offload"}
    for name in names:
        item=devices.get(name)
        if not item or not all(item.get(k) is True for k in ("physical","carrier","no_addresses","no_routes","no_master")):
            continue
        item["dedicated"]=True
        try:
            result=runner(["ethtool","-k",name],check=True,capture_output=True,text=True,timeout=10)
            features={}
            for line in result.stdout.splitlines():
                match=re.fullmatch(r"([a-z0-9-]+):\s+(on|off)(?:\s+\[fixed\])?",line.strip())
                if match:
                    features[match[1]]=match[2]
            item["offloads_verified"]=all(features.get(k)=="off" for k in required)
        except (OSError,subprocess.SubprocessError,ValueError):
            item["offloads_verified"]=False
    return devices

if __name__=="__main__":
    print(json.dumps(inventory(),indent=2))
