"""Run one publication cycle without a broker, Supervisor or network."""
import io
import runpy
import json
import sys
import types
from pathlib import Path
from unittest.mock import Mock, patch

def exercise(script):
    code=compile(Path(__file__).with_name(script).read_text(),script,"exec")
    modules={name:types.ModuleType(name) for name in ("paho","paho.mqtt","paho.mqtt.client","event_status")}
    modules["event_status"].event_status=lambda:{}
    modules["paho"].mqtt=modules["paho.mqtt"]
    mqtt=modules["paho.mqtt"].client=modules["paho.mqtt.client"]
    mqtt.CallbackAPIVersion=Mock()
    mqtt.Client=Mock()
    mqtt.MQTT_ERR_SUCCESS=0
    client=mqtt.Client.return_value
    client.publish.return_value.rc=0
    client.publish.return_value.is_published.return_value=True
    selection=Mock()
    selection.read.return_value="auto"
    selection.choices.return_value=["auto","eth0"]
    names=runpy.run_path(str(Path(__file__).with_name("rule-status-v013.py")))["NAMES"]
    deps={"NAMES":names,"RuleStatus":lambda:Mock(read=lambda path:{}),"Selection":lambda *a:selection,
          "resolve":lambda lang:"en","read":lambda path:{},"storage_status":lambda path:{},
          "database_check":lambda path:{},
          "check":lambda opts:dict(interfaces=["eth0"],selected="eth0",warning="",reason="ok")}
    response=io.BytesIO(b'{"data":{"username":"test","password":"test","host":"test","port":1883}}')
    response.status=200
    with patch.dict(sys.modules,modules),patch.dict("os.environ",{"SUPERVISOR_TOKEN":"test"},clear=True), \
         patch("http.client.HTTPConnection.request"),patch("http.client.HTTPConnection.getresponse",return_value=response), \
         patch("runpy.run_path",return_value=deps),patch("builtins.open",side_effect=lambda *a:io.StringIO("{}")), \
         patch("time.sleep",side_effect=SystemExit):
        try:
            exec(code,{})
        except SystemExit:
            pass
    assert mqtt.Client.call_args.kwargs["client_id"]=="hacze_scutelis"
    base="hacze/scutelis/"
    assert client.will_set.call_args.args[0]==base+"availability"
    topics=set()
    ids=set()
    for call in client.publish.call_args_list:
        topic,payload=call.args
        topics.add(topic)
        if topic.startswith(base):
            continue
        _,kind,slug,key,suffix=topic.split("/")
        assert topic.startswith("homeassistant/") and slug=="hacze_scutelis" and suffix=="config"
        data=json.loads(payload)
        uid=data["unique_id"]
        assert uid not in ids and uid=="hacze_scutelis_"+key+("_select" if kind=="select" else "")
        ids.add(uid)
        assert data["device"]==dict(identifiers=[slug],name="HACZE SCUTELIS",manufacturer="HACZE",model="SCUTELIS")
        assert all(v.startswith(base) for k,v in data.items() if k.endswith("_topic"))
    assert {base+"availability",base+"status"}<=topics and "hacze_scutelis_suricata_version" in ids
    if script=="mqtt-status-v013.py":
        assert "hacze_scutelis_network_interface_select" in ids and base+"interface/state" in topics
    print(script,len(ids),"discovery IDs verified")

for filename in ("mqtt-status-v011.py","mqtt-status-v013.py"):
    exercise(filename)
