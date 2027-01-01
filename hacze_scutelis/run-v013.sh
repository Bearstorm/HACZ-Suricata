#!/bin/sh
set -eu

echo "HACZE SCUTELIS 0.21.0"
suricata -V

mkdir -p /data/rules /data/logs /data/update /data/status
rm -f /data/status/capture.json /data/last_selftest

python3 /watchdog-v011.py capture 90 python3 /live-capture-v013.py &
python3 /watchdog-v011.py collector 600 python3 /collector-runtime-v011.py &
python3 /watchdog-v011.py ips-history 90 python3 /opt/hacze_scutelis/ips/ips-history-service.py /data/ips-runtime /data/ips-history &

python3 /watchdog-v011.py maintenance 4200 /maintenance-v013.sh &
python3 /mqtt-optional-v013.py &
python3 /watchdog-v011.py web 900 python3 /web-v013.py &

if python3 /storage-guard-v011.py /data; then
if [ ! -s /data/rules/suricata.rules ]; then
    echo "No cached rules; running in diagnostic mode until download succeeds"
fi

if [ -s /data/rules/suricata.rules ]; then

echo "Testing persistent rules"
python3 /diagnostic-budget-v011.py suricata -T \
    -c /etc/suricata/suricata.yaml \
    -S /data/rules/suricata.rules \
    -l /data/logs || { echo "Cached rules failed validation"; rm -f /data/last_selftest; exit 1; }

fi
echo "Persistent rule check completed (if available)"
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
    echo "Offline selftest failed; live capture remains disabled until verified"
    rm -f /data/last_selftest
fi


/collector-test.sh
python3 /collector-v011-test.py
else
    echo HACZE_SCUTELIS_STORAGE_PROTECTIVE_MODE
fi

while true; do
    if /update-rules-v013.sh; then
        interval=$(python3 /rule-sources-v013.py interval) || interval=3600
        sleep "$interval"
    else
        echo "HACZE SCUTELIS RULE UPDATE FAILED - keeping existing rules"
        sleep 3600
    fi
done
