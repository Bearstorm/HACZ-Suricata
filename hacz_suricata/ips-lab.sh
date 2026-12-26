#!/bin/sh
set -eu
tmp=$(mktemp -d)
pid=""
cleanup() {
  rc=$?
  if [ "$rc" -ne 0 ]; then
    for log in "$tmp/process.log" "$tmp/suricata.log" "$tmp/stats.log" "$tmp/eve.json"; do
      if [ -f "$log" ]; then echo "=== $log ==="; tail -n 40 "$log"; fi
    done
  fi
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
  ip netns exec "$ns" ethtool -K "$dev" gro off gso off tso off tx off
done
python3 - "$tmp" <<'PY'
import runpy,sys,yaml
from pathlib import Path
p=Path(sys.argv[1])
base=yaml.safe_load(Path('/etc/suricata/suricata.yaml').read_text())
candidate=yaml.safe_load(runpy.run_path('hacz_suricata/ips-inline-config.py')['render']('ips0','ips1'))
base.update(candidate)
base['default-log-dir']=str(p)
base['default-rule-path']=str(p)
base['rule-files']=['test.rules']
base['unix-command']={'enabled':True,'filename':str(p/'command.sock')}
(p/'config.yaml').write_text(yaml.safe_dump(base, version=(1,1), explicit_start=True))
(p/'test.rules').write_text('drop icmp any any -> any any (msg:"HACZ LAB DROP"; itype:8; sid:990001; rev:1;)\n')
PY
ip netns exec haczips suricata -T -c "$tmp/config.yaml" -S "$tmp/test.rules" -l "$tmp"
ip netns exec haczips suricata --af-packet -c "$tmp/config.yaml" -l "$tmp" >"$tmp/process.log" 2>&1 &
pid=$!
sleep 8
kill -0 "$pid"
# ARP must pass while ICMP echo requests are dropped.
ip netns exec haczleft arping -c 2 -w 4 -I left0 198.18.0.2
if ip netns exec haczleft ping -c 2 -W 1 198.18.0.2; then echo 'Unexpected ICMP forwarding'; exit 1; fi
# Verify normal UDP traffic also crosses the inline pair.
ip netns exec haczright python3 -c 'import socket; s=socket.socket(socket.AF_INET,socket.SOCK_DGRAM); s.bind(("198.18.0.2",19001)); s.settimeout(8); data,addr=s.recvfrom(1024); assert data==b"HACZ benign"; s.sendto(data,addr)' &
receiver=$!
sleep 1
ip netns exec haczleft python3 -c 'import socket; s=socket.socket(socket.AF_INET,socket.SOCK_DGRAM); s.settimeout(5); s.sendto(b"HACZ benign",("198.18.0.2",19001)); assert s.recvfrom(1024)[0]==b"HACZ benign"'
wait "$receiver"
# Validate and atomically replace the lab rules, then request synchronous reload.
python3 - "$tmp" <<'PY'
import runpy,sys
from pathlib import Path
p=Path(sys.argv[1])
source=p/'source.rules'
source.write_text((p/'test.rules').read_text())
runpy.run_path('hacz_suricata/ips-rule-stage.py')['stage'](source,[],p/'config.yaml',p/'test.rules')
PY
ip netns exec haczips suricatasc -c reload-rules "$tmp/command.sock" > "$tmp/reload.json"
cat "$tmp/reload.json"
python3 -c 'import json,sys; assert json.load(open(sys.argv[1]))["return"]=="OK"' "$tmp/reload.json"
kill -0 "$pid"
ip netns exec haczleft ping -c 2 -W 2 198.18.0.2
sleep 3
kill -INT "$pid"
wait "$pid"
pid=""
python3 - "$tmp/eve.json" <<'PY'
import json,sys
events=[json.loads(line) for line in open(sys.argv[1])]
assert any(e.get("event_type")=="alert" and e.get("alert",{}).get("signature_id")==990001 and e["alert"].get("action")=="blocked" for e in events), "No explicit blocked verdict"
PY
