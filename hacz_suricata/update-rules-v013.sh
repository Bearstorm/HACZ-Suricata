#!/bin/sh
set -eu

python3 /storage-guard-v011.py /data || exit 1

STAGE=$(mktemp -d /data/rules-stage.XXXXXX)
trap 'rm -rf "$STAGE"' EXIT

echo "Checking detection rule updates"

python3 /rule-sources-v013.py download "$STAGE"

python3 /diagnostic-budget-v011.py suricata -T \
    -c /etc/suricata/suricata.yaml \
    -S "$STAGE/suricata.rules" \
    -l /data/logs

python3 /storage-guard-v011.py /data || exit 1

cp "$STAGE/rule-diagnostics.json" /data/rules/rule-diagnostics.json.new
cp "$STAGE/suricata.rules" /data/rules/suricata.rules.new
mv /data/rules/suricata.rules.new /data/rules/suricata.rules

mv /data/rules/rule-diagnostics.json.new /data/rules/rule-diagnostics.json
echo "HACZ RULE UPDATE PASSED"
date -Iseconds > /data/last_update
