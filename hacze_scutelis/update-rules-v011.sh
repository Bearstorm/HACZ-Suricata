#!/bin/sh
set -eu

python3 /storage-guard-v011.py /data || exit 1

STAGE=$(mktemp -d /data/rules-stage.XXXXXX)
trap 'rm -rf "$STAGE"' EXIT

echo "Checking detection rule updates"

suricata-update \
    --data-dir /data/update \
    --output "$STAGE"

python3 /diagnostic-budget-v011.py suricata -T \
    -c /etc/suricata/suricata.yaml \
    -S "$STAGE/suricata.rules" \
    -l /data/logs

python3 /storage-guard-v011.py /data || exit 1

cp "$STAGE/suricata.rules" /data/rules/suricata.rules.new
mv /data/rules/suricata.rules.new /data/rules/suricata.rules

echo "HACZE SCUTELIS RULE UPDATE PASSED"
date -Iseconds > /data/last_update
