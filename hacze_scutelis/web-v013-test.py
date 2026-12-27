import http.client
import json
import runpy
import tempfile
import threading
from pathlib import Path
from urllib.parse import urlencode

m = runpy.run_path(str(Path(__file__).with_name("web-v013.py")))
for version in ("2026.12.2","2026.12.10","2027.1.0","2030.12.1"):
    assert m["supported_supervisor_version"](version),version
for version in ("2026.12.1","2026.11.99","2025.12.2","2027.0.0","2027.13.0","2027.1.0b1","",None,2027):
    assert not m["supported_supervisor_version"](version),version

with tempfile.TemporaryDirectory() as d:
    root = Path(d)
    m["page"].__globals__["ROOT"] = root
    (root / "options.json").write_text(json.dumps({"et_pro_key":"fixture-private-key","live_capture":False}))
    class TestHandler(m["Handler"]):
        def allowed(self):
            return self.headers.get("X-Test-Allow") == "yes"
    server = m["HTTPServer"](("127.0.0.1",0),TestHandler)
    thread = threading.Thread(target=server.serve_forever,daemon=True)
    thread.start()
    def request(method="GET",fields=None,allowed=True):
        conn = http.client.HTTPConnection("127.0.0.1",server.server_port,timeout=10)
        headers = {"Accept-Language":"sk-SK"}
        if allowed:
            headers["X-Test-Allow"]="yes"
        body = None
        if fields is not None:
            body = urlencode(fields,doseq=True)
            headers["Content-Type"]="application/x-www-form-urlencoded"
        conn.request(method,"/",body,headers)
        response=conn.getresponse()
        result=response.status,response.read().decode()
        conn.close()
        return result
    try:
        for method in ("GET","POST","HEAD","OPTIONS","PUT","DELETE"):
            assert request(method,allowed=False)[0]==403
        conn=http.client.HTTPConnection("127.0.0.1",server.server_port,timeout=10)
        conn.putrequest("POST","/")
        conn.putheader("X-Test-Allow","yes")
        conn.putheader("Content-Type","application/x-www-form-urlencoded")
        conn.putheader("Content-Length","0")
        conn.putheader("Content-Length","1")
        conn.endheaders()
        assert conn.getresponse().status==400
        conn.close()
        code,body=request()
        assert code==200 and "Nastavenia" in body
        assert "<title>HACZE SCUTELIS</title>" in body and "Intelligent Network Defense" in body
        assert "Tvoja sieť. Tvoj štít." in body
        assert 'data-theme="auto"' in body and "prefers-color-scheme:dark" in body
        assert "fixture-private-key" not in body
        fields={"token":m["TOKEN"],"language":"en","interface":"auto","feed":"et/open","extra":["oisf/trafficid"],"interval":"12"}
        assert request("POST",dict(fields,token="bad"))[0]==403
        assert request("POST",dict(fields,interval="1"))[0]==400
        assert request("POST",dict(fields,live_capture="true"))[0]==400
        assert not (root/"status/feed-settings.json").exists()
        assert request("POST",fields)[0]==303
        english=request()[1]
        assert "Settings" in english and "Your Network. Your Shield." in english
        for theme in ("dark","light","auto"):
            assert request("POST",dict(fields,theme=theme))[0]==303
            assert f'data-theme="{theme}"' in request()[1]
            assert (root/"status/theme").read_text().strip()==theme
        assert request("POST",dict(fields,theme="invalid"))[0]==400
        assert (root/"status/theme").read_text().strip()=="auto"
        saved=json.loads((root/"status/feed-settings.json").read_text())
        assert saved["update_interval_hours"]==12
        assert "fixture-private-key" not in json.dumps(saved)
        assert json.loads((root/"options.json").read_text())["live_capture"] is False
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=5)
print("HACZE_SCUTELIS_WEB_WITHOUT_MQTT_TEST_PASSED")
