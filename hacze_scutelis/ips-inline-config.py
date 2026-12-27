"""Generate candidate Suricata inline config; never apply or launch it."""
import re
def render(a,b):
    if a==b or not all(isinstance(n,str) and re.fullmatch(r"[A-Za-z0-9_.-]{1,15}",n) for n in (a,b)):
        raise ValueError("Invalid interface pair")
    lines=["%YAML 1.1","---","af-packet:"]
    for i,(src,dst) in enumerate(((a,b),(b,a)),1):
        lines.extend([f'  - interface: "{src}"',f"    cluster-id: {90+i}","    cluster-type: cluster_flow","    threads: 1","    use-mmap: yes","    tpacket-v3: no","    copy-mode: ips",f'    copy-iface: "{dst}"'])
    lines.extend(["stream:","  inline: yes"])
    return "\n".join(lines)+"\n"
