#!/bin/sh
set -eu
tmp=$(mktemp -d)
pid=""
cleanup() {
  if [ -n "$pid" ]; then kill "$pid" 2>/dev/null || true; wait "$pid" 2>/dev/null || true; fi
  for n in haczleft haczips haczright; do ip netns del "$n" 2>/dev/null || true; done
  rm -rf "$tmp"
}
trap cleanup EXIT
for n in haczleft haczips haczright; do ip netns add "$n"; done
ip link add left0 type veth peer name ips0
ip link add right0 type veth peer name ips1
ip link set left0 netns haczleft
ip link set right0 netns haczright
ip link set ips0 netns haczips
ip link set ips1 netns haczips
ip -n haczleft addr add 198.18.0.1/24 dev left0
ip -n haczright addr add 198.18.0.2/24 dev right0
for pair in 'haczleft left0' 'haczright right0' 'haczips ips0' 'haczips ips1'; do
  ns=${pair%% *}
  dev=${pair#* }
  ip -n "$ns" link set "$dev" up
  ip netns exec "$ns" ethtool -K "$dev" gro off gso off tso off
done
python3 - "$tmp" <<'PY'
import runpy,sys,yaml
from pathlib import Path
p=Path(sys.argv[1])
base=yaml.safe_load(Path('/etc/suricata/suricata.yaml').read_text())
candidate=yaml.safe_load(runpy.run_path('hacz_suricata/ips-inline-config.py')['render']('ips0','ips1'))
base.update(candidate)
base['default-log-dir']=str(p)
base['unix-command']={'enabled':False}
(p/'config.yaml').write_text(yaml.safe_dump(base, version=(1,1), explicit_start=True))
(p/'test.rules').write_text('drop icmp any any -> any any (msg:"HACZ LAB DROP"; itype:8; sid:990001; rev:1;)\n')
PY
ip netns exec haczips suricata -T -c "$tmp/config.yaml" -S "$tmp/test.rules" -l "$tmp"
ip netns exec haczips suricata --af-packet -c "$tmp/config.yaml" -S "$tmp/test.rules" -l "$tmp" >"$tmp/process.log" 2>&1 &
pid=$!
sleep 8
kill -0 "$pid"
# ARP must pass while ICMP echo requests are dropped.
ip netns exec haczleft arping -c 2 -w 4 -I left0 198.18.0.2
if ip netns exec haczleft ping -c 2 -W 1 198.18.0.2; then echo 'Unexpected ICMP forwarding'; exit 1; fi
sleep 3
kill -INT "$pid"
wait "$pid"
pid=""
grep -q 'HACZ LAB DROP' "$tmp/eve.json"
