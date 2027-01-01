FROM debian:trixie-slim

RUN apt-get update \
    && apt-get install -y --no-install-recommends \
       suricata suricata-update ca-certificates python3-paho-mqtt iproute2 ethtool python3-yaml ieee-data \
    && rm -rf /var/lib/apt/lists/*

COPY run-v013.sh /run.sh
RUN chmod +x /run.sh

CMD ["/run.sh"]

COPY selftest.py /selftest.py
COPY selftest.rules /selftest.rules

COPY update-rules.sh /update-rules.sh
RUN chmod +x /update-rules.sh

COPY maintenance.sh /maintenance.sh
RUN chmod +x /maintenance.sh

COPY mqtt-status-v013.py /mqtt-status.py

COPY watchdog.sh /watchdog.sh
RUN chmod +x /watchdog.sh

COPY event-status.py /event_status.py

COPY event-collector.py /event-collector.py
COPY collector-test.sh /collector-test.sh
RUN chmod +x /collector-test.sh

COPY incremental-collector-v010.py /incremental-collector-v010.py
COPY collector-runtime-v010.py /collector-runtime-v010.py
COPY collector-v010-test.py /collector-v010-test.py

COPY storage-guard-v011.py /storage-guard-v011.py
COPY storage-health-v011.py /storage-health-v011.py
COPY storage-limits-v011.py /storage-limits-v011.py
COPY collector-runtime-v011.py /collector-runtime-v011.py
COPY incremental-collector-v011.py /incremental-collector-v011.py
COPY collector-v011-test.py /collector-v011-test.py
COPY maintenance-v011.sh /maintenance-v011.sh
COPY update-rules-v011.sh /update-rules-v011.sh
RUN chmod +x /maintenance-v011.sh /update-rules-v011.sh

COPY log-rotation-v011.py /log-rotation-v011.py

COPY diagnostic-budget-v011.py /diagnostic-budget-v011.py

COPY watchdog-v011.py /watchdog-v011.py

COPY rule-sources-v012.py /rule-sources-v012.py
COPY update-rules-v012.sh /update-rules-v012.sh
RUN chmod +x /update-rules-v012.sh

COPY rule-sources-v013.py /rule-sources-v013.py
COPY rule-diagnostics-v013.py /rule-diagnostics-v013.py
COPY rule-status-v013.py /rule-status-v013.py
COPY maintenance-v013.sh /maintenance-v013.sh
COPY update-rules-v013.sh /update-rules-v013.sh
RUN chmod +x /maintenance-v013.sh /update-rules-v013.sh

COPY live-preflight-v013.py /live-preflight-v013.py

COPY interface-selection-v013.py /interface-selection-v013.py

COPY logo-en.svg logo-sk.svg logo-en.png logo-sk.png logo.png icon.png favicon.ico /
COPY config.yaml /config.yaml
COPY web-v013.py /web-v013.py
COPY mqtt-optional-v013.py /mqtt-optional-v013.py

COPY language-v013.py /language-v013.py

COPY feed-settings-v013.py /feed-settings-v013.py

COPY live-capture-v013.py /live-capture-v013.py
COPY capture-status-v013.py /capture-status-v013.py

COPY capture-metrics-v014.py /capture-metrics-v014.py

COPY alert-history-v014.py /alert-history-v014.py
COPY alert-view-v017.py /alert-view-v017.py
COPY device-names-v017.py /device-names-v017.py
COPY scanner-v018.py /scanner-v018.py
COPY dates-v020.py /dates-v020.py
COPY addresses-v020.py /addresses-v020.py
COPY home-socket-v020.py /home-socket-v020.py
COPY notify-v020.py /notify-v020.py
COPY localize-v020.py /localize-v020.py
COPY visibility-v022.py /visibility-v022.py
COPY setup-guide-v022.py /setup-guide-v022.py
COPY listener-v023.py /listener-v023.py

# Experimental diagnostic modules only; existing IDS entrypoint remains unchanged.
COPY ips-preflight.py ips-inventory.py ips-inline-config.py ips-rule-policy.py ips-rule-stage.py ips-emergency.py ips-runtime.py ips-launch-plan.py ips-full-config.py ips-process.py ips-start-validation.py ips-owner.py ips-engine-ready.py ips-control.py ips-http-auth.py ips-ingress-auth.py ips-http-dispatch.py ips-http-adapter.py ips-controls-panel.py ips-history.py ips-history-store.py ips-history-panel.py ips-history-collect.py ips-history-service.py ips-notifications.py /opt/hacze_scutelis/ips/
