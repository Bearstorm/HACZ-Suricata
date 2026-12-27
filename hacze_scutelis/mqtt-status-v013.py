import json
import runpy
import os
import time
import http.client
import socket
import queue
import paho.mqtt.client as mqtt
from event_status import event_status
rule_status_module = runpy.run_path("/rule-status-v013.py")
rule_status = rule_status_module["RuleStatus"]()

BASE = "hacze/scutelis"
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
    client_id="hacze_scutelis"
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
selection_commands = queue.Queue(maxsize=32)
selection_topic = BASE + "/interface/set"

def on_connect(client, userdata, flags, reason_code, properties):
    if not reason_code.is_failure:
        client.subscribe(selection_topic, qos=1)

def on_message(client, userdata, message):
    if message.topic != selection_topic or message.retain or len(message.payload) > 64:
        return
    try:
        selection_commands.put_nowait(message.payload.decode("utf-8"))
    except (UnicodeError, queue.Full):
        pass

client.on_connect = on_connect
client.on_message = on_message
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
    "identifiers": ["hacze_scutelis"],
    "name": "HACZE SCUTELIS",
    "manufacturer": "HACZE",
    "model": "SCUTELIS"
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

preflight = runpy.run_path("/live-preflight-v013.py")
try:
    with open("/data/options.json") as f:
        options = json.load(f)
except (OSError, ValueError):
    options = {}
if not isinstance(options, dict):
    options = {}
sensors.update({"capture_interface":"Vybrané sieťové rozhranie","capture_warning":"Upozornenie sieťového rozhrania","capture_selection_status":"Stav výberu sieťového rozhrania"})
english_names = {"mode":"Operating mode","version":"Add-on version","suricata_version":"Suricata version","active_rules":"Active rules","last_rule_update":"Last rule update","last_selftest":"Last diagnostic test","last_maintenance":"Last maintenance","live_capture":"Live monitoring","rotation_candidates":"Rotation candidates","collector_ok":"Collector status","storage_ok":"Storage status","log_bytes":"Log size","database_bytes":"Database size","free_bytes":"Free space","database_ok":"Database integrity","alerts_total":"Total alerts","alerts_high":"High severity","alerts_medium":"Medium severity","alerts_low":"Low severity","last_alert":"Last alert","packets_processed":"Processed packets","packets_dropped":"Dropped packets","rule_report_status":"Rule diagnostics status","rule_report_time":"Rule diagnostics time","rule_bytes":"Rule size","unique_rule_ids":"Unique rules","duplicate_rule_ids":"Duplicate rules","download_diagnostics_seconds":"Download and diagnostics duration","update_child_cpu_seconds":"Update CPU time","update_child_peak_rss_kib":"Update process peak RSS","et_open_rules":"ET Open rules","et_pro_rules":"ET Pro rules","trafficid_rules":"OISF Traffic ID rules","sslbl_rules":"SSLBL rules","feodo_rules":"Feodo Tracker rules","capture_interface":"Selected network interface","capture_warning":"Network interface warning","capture_selection_status":"Network interface selection status"}

selection_module = runpy.run_path("/interface-selection-v013.py")
selection = selection_module["Selection"]("/data/status/interface-selection", options.get("capture_interface", "auto"))
language_selection = selection_module["Selection"]("/data/status/language", options.get("language", "auto"))
resolve_language = runpy.run_path("/language-v013.py")["resolve"]
options["language"] = resolve_language(language_selection.read())
sensors = {key: english_names[key] for key in sensors} if options["language"] != "sk" else sensors
select_config_topic = "homeassistant/select/hacze_scutelis/network_interface/config"
select_state_topic = BASE + "/interface/state"
last_choices = None

def update_selection():
    global last_choices
    network = preflight["check"](options)
    cards = network["interfaces"]
    while True:
        try:
            value = selection_commands.get_nowait()
        except queue.Empty:
            break
        selection.save(value, cards)
    choices = selection.choices(cards)
    if choices != last_choices:
        config = {
            "name": "Výber sieťovej karty" if options.get("language") == "sk" else "Network interface selection",
            "unique_id": "hacze_scutelis_network_interface_select",
            "command_topic": selection_topic, "state_topic": select_state_topic,
            "availability_topic": BASE + "/availability",
            "options": choices, "device": device, "qos": 1, "retain": False
        }
        publish_checked(select_config_topic, json.dumps(config), qos=1, retain=True)
        last_choices = choices
    chosen = selection.read()
    publish_checked(select_state_topic, chosen if chosen in choices else "", qos=1, retain=True)
    return preflight["check"](dict(options, capture_interface=chosen))

for key, name in sensors.items():
    config = {
        "name": name,
        "unique_id": "hacze_scutelis_" + key,
        "state_topic": BASE + "/status",
        "availability_topic": BASE + "/availability",
        "expire_after": 180,
        "value_template": "{{ value_json." + key + " }}",
        "device": device
    }

    if key == "capture_interface":
        config["json_attributes_topic"] = BASE + "/status"
        config["json_attributes_template"] = '{{ {"available_interfaces": value_json.available_interfaces} | tojson }}'
    if key in ("log_bytes","database_bytes","free_bytes","rule_bytes"):
        config.update(unit_of_measurement="B",device_class="data_size",state_class="measurement")
    if key in ("download_diagnostics_seconds", "update_child_cpu_seconds"):
        config.update(unit_of_measurement="s", device_class="duration", state_class="measurement")
    if key == "update_child_peak_rss_kib":
        config.update(unit_of_measurement="KiB", device_class="data_size", state_class="measurement")
    publish_checked(
        "homeassistant/sensor/hacze_scutelis/" +
        key + "/config",
        json.dumps(config), qos=1, retain=True
    )

print("HACZE SCUTELIS MQTT DISCOVERY PUBLISHED", flush=True)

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
        status.update(runpy.run_path("/capture-status-v013.py")["read"]("/data"))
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
        network = update_selection()
        status.update(capture_interface=network["selected"], capture_warning=network["warning"], capture_selection_status=network["reason"], available_interfaces=network["interfaces"])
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

        if os.environ.get("HACZE_SCUTELIS_HEARTBEAT"):
            with open(os.environ["HACZE_SCUTELIS_HEARTBEAT"],"w") as heartbeat:
                heartbeat.write("alive")
        print("HACZE SCUTELIS MQTT STATUS PUBLISHED", flush=True)

    except Exception as error:
        print("HACZE SCUTELIS MQTT STATUS ERROR:",
              type(error).__name__, flush=True)

    time.sleep(60)
