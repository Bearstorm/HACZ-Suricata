#!/bin/sh
set -eu

STAGE=$(mktemp -d /data/rules-stage.XXXXXX)
trap 'rm -rf "$STAGE"' EXIT

echo "Checking detection rule updates"

suricata-update \
    --data-dir /data/update \
    --output "$STAGE"

suricata -T \
    -c /etc/suricata/suricata.yaml \
    -S "$STAGE/suricata.rules" \
    -l /data/logs

cp "$STAGE/suricata.rules" /data/rules/suricata.rules.new
mv /data/rules/suricata.rules.new /data/rules/suricata.rules

echo "HACZE SCUTELIS RULE UPDATE PASSED"
date -Iseconds > /data/last_update
