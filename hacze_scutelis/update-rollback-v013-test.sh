#!/bin/sh
# Copyright (c) 2026 Bearstorm
set -eu
mkdir -p /data/rules /data/logs /data/update
printf 'known-good\n' > /data/rules/suricata.rules
cp /data/rules/suricata.rules /tmp/expected-rules
printf 'previous-update\n' > /data/last_update
cp /data/last_update /tmp/expected-update
printf 'known-report\n' > /data/rules/rule-diagnostics.json
cp /data/rules/rule-diagnostics.json /tmp/expected-report
# Force failure using a missing subscription, without contacting ET Pro.
printf '%s\n' '{"rule_feed":"et/pro","et_pro_key":""}' > /data/options.json
if /update-rules-v013.sh; then
    echo "Missing subscription unexpectedly accepted"
    exit 1
fi
cmp /tmp/expected-rules /data/rules/suricata.rules
cmp /tmp/expected-update /data/last_update
cmp /tmp/expected-report /data/rules/rule-diagnostics.json
test -z "$(find /data -maxdepth 1 -name 'rules-stage.*' -print)"
# Force the real updater to fail with network disabled.
printf '%s\n' '{"rule_feed":"et/open"}' > /data/options.json
if /update-rules-v013.sh; then
    echo "Offline update unexpectedly succeeded"
    exit 1
fi
cmp /tmp/expected-rules /data/rules/suricata.rules
cmp /tmp/expected-update /data/last_update
cmp /tmp/expected-report /data/rules/rule-diagnostics.json
test -z "$(find /data -maxdepth 1 -name 'rules-stage.*' -print)"
test -z "$(find /data/update -name 'feeds-*' -print)"
test -z "$(find /data/update -name 'inventory-*' -print)"
echo HACZE_SCUTELIS_UPDATE_V013_ROLLBACK_PASSED
grep -q '"state":"failed"' /data/update/attempt.json
