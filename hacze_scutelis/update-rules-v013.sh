#!/bin/sh
set -eu

record_attempt() {
    ( file=$(mktemp /data/update/.attempt.XXXXXX) &&
      printf '{"state":"%s","time":"%s"}\n' "$1" "$(date -Iseconds)" > "$file" &&
      mv "$file" /data/update/attempt.json ) || echo "HACZE SCUTELIS update status unavailable"
}
finish_attempt() {
    rc=$?
    if [ -n "${STAGE:-}" ]; then rm -rf "$STAGE"; fi
    if [ "$rc" -eq 0 ]; then record_attempt success; else record_attempt failed; fi
    exit "$rc"
}
STAGE=
trap finish_attempt EXIT
record_attempt started

python3 /storage-guard-v011.py /data || exit 1

STAGE=$(mktemp -d /data/rules-stage.XXXXXX)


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
echo "HACZE SCUTELIS RULE UPDATE PASSED"
date -Iseconds > /data/last_update
