#!/bin/sh
set -eu
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
suricata-update --no-test --no-reload --output "$tmp/feed"
python3 - "$tmp" <<'PY'
import runpy,sys
from pathlib import Path
p=Path(sys.argv[1])
source=p/'feed'/'suricata.rules'
assert source.stat().st_size>100000
stage=runpy.run_path('/opt/hacze_scutelis/ips/ips-rule-stage.py')['stage']
stage(source,{},Path('/etc/suricata/suricata.yaml'),p/'candidate.rules')
print("Public feed candidate validated")
PY
