#!/bin/sh
set -eu

echo "HACZE SCUTELIS 0.12.0"
suricata -V

mkdir -p /data/rules /data/logs /data/update

if python3 /storage-guard-v011.py /data; then
if [ ! -s /data/rules/suricata.rules ]; then
    echo "Downloading detection rules"
    /update-rules-v012.sh
fi


echo "Testing persistent rules"
python3 /diagnostic-budget-v011.py suricata -T \
    -c /etc/suricata/suricata.yaml \
    -S /data/rules/suricata.rules \
    -l /data/logs

echo "Configuration test completed"
du -sh /data/rules /data/logs

echo "Starting HACZE SCUTELIS offline detection test"
mkdir -p /data/selftest
rm -f /data/selftest/eve.json

python3 /selftest.py

python3 /diagnostic-budget-v011.py suricata \
    -c /etc/suricata/suricata.yaml \
    -r /tmp/hacze-scutelis-test.pcap \
    -S /selftest.rules \
    -l /data/selftest

if grep -q 'HACZE SCUTELIS IDS SELFTEST' \
    /data/selftest/eve.json; then
    echo "HACZE SCUTELIS SELFTEST PASSED"
    date -Iseconds > /data/last_selftest
else
    echo "HACZE SCUTELIS SELFTEST FAILED"
    exit 1
fi


/collector-test.sh
python3 /collector-v011-test.py
else
    echo HACZE_SCUTELIS_STORAGE_PROTECTIVE_MODE
fi
python3 /watchdog-v011.py collector 600 python3 /collector-runtime-v011.py &

python3 /watchdog-v011.py maintenance 4200 /maintenance-v011.sh &
python3 /watchdog-v011.py mqtt 900 python3 /mqtt-status.py &

while true; do
    if /update-rules-v012.sh; then
        interval=$(python3 /rule-sources-v012.py interval) || interval=3600
        sleep "$interval"
    else
        echo "HACZE SCUTELIS RULE UPDATE FAILED - keeping existing rules"
        sleep 3600
    fi
done
