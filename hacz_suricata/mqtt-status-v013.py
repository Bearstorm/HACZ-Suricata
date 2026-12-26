import json
import runpy
import os
import time
import http.client
import socket
import paho.mqtt.client as mqtt
from event_status import event_status
rule_status_module = runpy.run_path("/rule-status-v013.py")
rule_status = rule_status_module["RuleStatus"]()

BASE = "hacz/suricata"
health = runpy.run_path("/storage-health-v011.py")

class UnixHTTP(http.client.HTTPConnection):
    def connect(self):
        self.sock=socket.socket(socket.AF_UNIX,socket.SOCK_STREAM)
        self.sock.settimeout(self.timeout)
        self.sock.connect("/run/supervisor/api/supervisor.sock")

def get_broker():
    connection=UnixHTTP("supervisor",timeout=15)
    try:
        connection.request("GET","/services/mqtt",headers={"Authorization":"Bearer "+os.environ["SUPERVISOR_TOKEN"]})
        response=connection.getresponse()
        if response.status!=200:
            raise RuntimeError("Supervisor MQTT API status "+str(response.status))
        return json.load(response)["data"]
    finally:
        connection.close()

broker=get_broker()

client = mqtt.Client(
    mqtt.CallbackAPIVersion.VERSION2,
    client_id="hacz_suricata"
)

client.username_pw_set(
    broker["username"], broker["password"]
)

client.will_set(
    BASE + "/availability",
    "offline", qos=1, retain=True
)

client.reconnect_delay_set(min_delay=1,max_delay=60)
client.connect(
    broker["host"], int(broker["port"]), 60
)
client.loop_start()

def publish_checked(topic,payload,**kwargs):
    info=client.publish(topic,payload,**kwargs)
    if info.rc!=mqtt.MQTT_ERR_SUCCESS:
        raise RuntimeError("MQTT publish rejected")
    info.wait_for_publish(timeout=15)
    if not info.is_published():
        raise TimeoutError("MQTT acknowledgement timeout")
    return info

device = {
    "identifiers": ["hacz_suricata"],
    "name": "HACZ Suricata IDS",
    "manufacturer": "HACZ",
    "model": "Suricata IDS"
}

sensors = {
    "mode": "Prevadzkovy rezim",
    "version": "Verzia doplnku",
    "suricata_version": "Verzia Suricaty",
    "active_rules": "Aktivne pravidla",
    "last_rule_update": "Posledna aktualizacia",
    "last_selftest": "Posledny diagnosticky test",
    "last_maintenance": "Posledna udrzba",
    "live_capture": "Zive monitorovanie"
}

sensors.update({
    "rotation_candidates": "Kandidati rotacie",
    "collector_ok": "Stav zberu",
    "storage_ok": "Stav uloziska",
    "log_bytes": "Velkost logov",
    "database_bytes": "Velkost databazy",
    "free_bytes": "Volne miesto",
    "database_ok": "Integrita databazy",
    "alerts_total": "Incidenty celkom",
    "alerts_high": "Vysoka zavaznost",
    "alerts_medium": "Stredna zavaznost",
    "alerts_low": "Nizka zavaznost",
    "last_alert": "Posledny incident",
    "packets_processed": "Spracovane pakety",
    "packets_dropped": "Zahodene pakety"
})

sensors.update(rule_status_module["NAMES"])

for key, name in sensors.items():
    config = {
        "name": name,
        "unique_id": "hacz_suricata_" + key,
        "state_topic": BASE + "/status",
        "availability_topic": BASE + "/availability",
        "expire_after": 180,
        "value_template": "{{ value_json." + key + " }}",
        "device": device
    }

    if key in ("log_bytes","database_bytes","free_bytes","rule_bytes"):
        config.update(unit_of_measurement="B",device_class="data_size",state_class="measurement")
    if key in ("download_diagnostics_seconds", "update_child_cpu_seconds"):
        config.update(unit_of_measurement="s", device_class="duration", state_class="measurement")
    if key == "update_child_peak_rss_kib":
        config.update(unit_of_measurement="KiB", device_class="data_size", state_class="measurement")
    publish_checked(
        "homeassistant/sensor/hacz_suricata/" +
        key + "/config",
        json.dumps(config), qos=1, retain=True
    )

print("HACZ MQTT DISCOVERY PUBLISHED", flush=True)

def read(path):
    try:
        with open(path) as f:
            return f.read().strip()
    except OSError:
        return None

while True:
    try:
        with open("/data/status/status.json") as f:
            status = json.load(f)
        status.update(event_status())
        status.update(health["database_check"]("/data/events/events.sqlite"))
        status.update(runpy.run_path("/storage-guard-v011.py")["storage_status"]("/data"))

        with open("/data/rules/suricata.rules") as f:
            status["active_rules"] = sum(
                1 for line in f
                if line.strip()
                and not line.lstrip().startswith("#")
            )

        status.update(rule_status.read("/data/rules"))
        status["last_rule_update"] = read(
            "/data/last_update"
        )
        status["last_selftest"] = read(
            "/data/last_selftest"
        )

        publish_checked(
            BASE + "/status",
            json.dumps(status),
            qos=1, retain=True
        )
        publish_checked(
            BASE + "/availability",
            "online", qos=1, retain=True
        )

        if os.environ.get("HACZ_HEARTBEAT"):
            with open(os.environ["HACZ_HEARTBEAT"],"w") as heartbeat:
                heartbeat.write("alive")
        print("HACZ MQTT STATUS PUBLISHED", flush=True)

    except Exception as error:
        print("HACZ MQTT STATUS ERROR:",
              type(error).__name__, flush=True)

    time.sleep(60)
