#!/bin/sh
set -eu
tmp=$(mktemp -d)
cleanup() {
  rc=$?
  if [ "$rc" -ne 0 ]; then
    for log in "$tmp/process.log" "$tmp/suricata.log" "$tmp/stats.log" "$tmp/eve.json"; do
      if [ -f "$log" ]; then echo "=== $log ==="; tail -n 40 "$log"; fi
    done
  fi
  for n in scutelisleft scutelisips scutelisright; do ip netns del "$n" 2>/dev/null || true; done
  rm -rf "$tmp"
}
trap cleanup EXIT
for n in scutelisleft scutelisips scutelisright; do ip netns add "$n"; done
ip link add left0 type veth peer name ips0
ip link add right0 type veth peer name ips1
ip link set left0 netns scutelisleft
ip link set right0 netns scutelisright
ip link set ips0 netns scutelisips
ip link set ips1 netns scutelisips
ip -n scutelisleft addr add 198.18.0.1/24 dev left0
ip -n scutelisright addr add 198.18.0.2/24 dev right0
for pair in 'scutelisleft left0' 'scutelisright right0' 'scutelisips ips0' 'scutelisips ips1'; do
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
build=runpy.run_path('hacze_scutelis/ips-full-config.py')['build']
(p/'config.yaml').write_text(build(base,'ips0','ips1',p))
(p/'test.rules').write_text('drop icmp any any -> any any (msg:"HACZE SCUTELIS LAB DROP"; itype:8; sid:990001; rev:1;)\n')
PY
# Standalone laboratory: no optional services or broker are started.
# Remove integration credentials from the environment of the controller.
env -u SUPERVISOR_TOKEN -u MQTT_HOST -u MQTT_USER -u MQTT_PASSWORD python3 hacze_scutelis/ips-lab-process.py "$tmp"
python3 - "$tmp/eve.json" <<'PY'
import json,sys
events=[json.loads(line) for line in open(sys.argv[1])]
assert any(e.get("event_type")=="alert" and e.get("alert",{}).get("signature_id")==990001 and e["alert"].get("action")=="blocked" for e in events), "No explicit blocked verdict"
PY

# Verify that the standalone history reader reports the actual EVE verdict.
python3 - "$tmp/eve.json" <<'PY'
import runpy,sys
read=runpy.run_path('hacze_scutelis/ips-history.py')['read']
events=read(sys.argv[1],verdict="blocked",limit=200)
assert any(e["signature_id"]=="990001" and e["verdict"]=="blocked" for e in events), "Blocked event missing from standalone history"
assert any(e["signature_id"]=="990002" for e in events), "Independent SID did not block"
assert all(e["verdict"]=="blocked" for e in events)
assert all(e["verdict"]=="detected" for e in read(sys.argv[1],verdict="detected"))
print("Standalone IPS history verified against actual EVE verdicts",flush=True)
PY

python3 - "$tmp" <<'PY'
import runpy,sys
from pathlib import Path
p=Path(sys.argv[1])
reader=runpy.run_path('hacze_scutelis/ips-history.py')['read']
store=runpy.run_path('hacze_scutelis/ips-history-store.py')
panel=runpy.run_path('hacze_scutelis/ips-history-panel.py')['render']
db=p/'ips-history.sqlite'
events=reader(p/'eve.json',limit=200)
store['ingest'](db,events)
store['ingest'](db,events)
rows=store['read'](db,'blocked',signature_id=990001)
assert rows and all(e['verdict']=='blocked' for e in rows)
assert 'Zablokované' in panel(db,verdict='blocked',signature_id=990001)
print("Standalone IPS persistent history and HTML view verified",flush=True)
PY

python3 - "$tmp" <<'PY'
import runpy,sys
from pathlib import Path
p=Path(sys.argv[1])
service=runpy.run_path('/opt/hacze_scutelis/ips/ips-history-service.py')
state=p/'ips-history'
for _ in range(100):
    result=service['tick'](p,state,min_free=0)
    assert result['state']=='ok',result
    if result['events']==0:
        break
store=runpy.run_path('/opt/hacze_scutelis/ips/ips-history-store.py')
assert store['read'](state/'history.sqlite','blocked',signature_id=990001)
web=runpy.run_path('/web-v013.py')
assert 'Zablokované' in web['ips_history_view']('verdict=blocked&signature_id=990001',p)
print('Packaged IPS history pipeline verified with real blocked traffic',flush=True)
PY
