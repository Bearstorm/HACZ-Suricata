import http.client
import json
import re
import hmac
import struct
import xml.etree.ElementTree as ET
import runpy
import tempfile
import threading
from pathlib import Path
from urllib.parse import urlencode

import yaml

manifest = yaml.safe_load(Path(__file__).with_name("config.yaml").read_text())
assert manifest.get("hassio_api") is True
assert manifest.get("hassio_role") == "default"
assert manifest.get("homeassistant_api") is True
assert manifest["options"]["mode"] == "ids"
assert manifest["options"]["live_capture"] is False
assert manifest["options"]["confirm_inline"] is False

m = runpy.run_path(str(Path(__file__).with_name("web-v013.py")))
for version in ("2026.12.2","2026.12.4","2026.12.10","2027.1.0","2030.12.1"):
    assert m["supported_supervisor_version"](version),version
for version in ("2026.12.1","2026.11.99","2025.12.2","2027.0.0","2027.13.0","2027.1.0b1","",None,2027):
    assert not m["supported_supervisor_version"](version),version

with tempfile.TemporaryDirectory() as d:
    root = Path(d)
    m["page"].__globals__["ROOT"] = root
    (root / "options.json").write_text(json.dumps({"et_pro_key":"fixture-private-key","live_capture":False}))
    class TestHandler(m["Handler"]):
        ips_trusted_supervisor=True
        peer="172.30.32.2"
        def setup(self):
            super().setup()
            self.client_address=(self.peer,self.client_address[1])
    admin={"X-Remote-User-Id":"a"*32,"X-Remote-User-Groups":"system-admin"}
    other={**admin,"X-Remote-User-Id":"b"*32}
    user={**admin,"X-Remote-User-Groups":"system-users"}
    server = m["HTTPServer"](("127.0.0.1",0),TestHandler)
    thread = threading.Thread(target=server.serve_forever,daemon=True)
    thread.start()
    def request(method="GET",fields=None,allowed=True,language="sk-SK",identity=admin,path="/"):
        conn = http.client.HTTPConnection("127.0.0.1",server.server_port,timeout=10)
        headers = {"Accept-Language":language}
        headers.update(identity)
        TestHandler.peer="172.30.32.2" if allowed else "127.0.0.1"
        body = None
        if fields is not None:
            body = urlencode(fields,doseq=True)
            headers["Content-Type"]="application/x-www-form-urlencoded"
        conn.request(method,path,body,headers)
        response=conn.getresponse()
        result=response.status,response.read().decode()
        conn.close()
        return result
    try:
        # First steps: an administrator chooses a card here, monitoring itself stays in the app configuration.
        check=m["page"].__globals__["preflight"]["check"]
        m["page"].__globals__["preflight"]["check"]=lambda opts: dict(check(opts),interfaces=["eth7"])
        body=request()[1]
        assert 'id="setup"' in body and 'action="./setup"' in body and "Prvé kroky" in body and 'id="visibility"' not in body
        token=re.search(r'name="token" value="([0-9a-f]{64})"',body).group(1)
        assert 'action="./setup"' not in request(identity=user)[1]
        assert request("POST",{"token":token,"interface":"eth7"},path="/setup",identity=user)[0]==403
        assert request("POST",{"token":"0"*64,"interface":"eth7"},path="/setup")[0]==403
        for bad in ("auto","eth8","../x"):
            assert request("POST",{"token":token,"interface":bad},path="/setup")[0]==400,bad
        assert request("POST",{"token":token,"interface":"eth7"},path="/setup")[0]==303
        assert 'action="./setup"' not in request()[1] and 'id="setup"' in request()[1]
        assert json.loads((root/"options.json").read_text())["live_capture"] is False
        (root/"status/interface-selection").unlink()
        m["page"].__globals__["preflight"]["check"]=check
        # Network scan: administrators only, one-time token, then the device list.
        class FakeScanner:
            calls=0
            last=""
            busy=False
            def running(self):
                return self.busy
            def start(self,where):
                FakeScanner.calls+=1
                if FakeScanner.calls==1:
                    self.busy=True
                    return "started"
                return "busy"
        real_scanner=m["page"].__globals__["scanner"]
        m["page"].__globals__["scanner"]=FakeScanner()
        status,body=request(path="/?dv=all")
        assert status==200 and 'id="devices"' in body
        scan_token=re.search(r'name="scan_token" value="([0-9a-f]+)"',body).group(1)
        assert 'name="scan_token"' not in request(path="/?dv=all",identity=user)[1]
        assert request("POST",{"scan_token":scan_token},path="/scan",identity=user)[0]==403
        assert request("POST",{"scan_token":"0"*64},path="/scan")[0]==403
        assert FakeScanner.calls==0
        assert request("POST",{"scan_token":scan_token},path="/scan")[0]==303
        fake=m["page"].__globals__["scanner"]
        body=request(path="/?dv=all")[1]
        assert "Skenujem sieť" in body and 'http-equiv="refresh"' in body
        fake.busy,fake.last=False,"failed"
        body=request(path="/?dv=all")[1]
        assert "Skenovanie zlyhalo" in body and 'http-equiv="refresh"' not in body
        status,body=request("POST",{"scan_token":scan_token},path="/scan")
        assert status==200 and "práve prebehlo" in body
        assert request(path="/?dv=bad")[0]==400
        m["page"].__globals__["scanner"]=real_scanner
        for method in ("GET","POST","HEAD","OPTIONS","PUT","DELETE"):
            assert request(method,allowed=False)[0]==403
        conn=http.client.HTTPConnection("127.0.0.1",server.server_port,timeout=10)
        TestHandler.peer="172.30.32.2"
        conn.putrequest("POST","/")
        for name,value in admin.items():
            conn.putheader(name,value)
        conn.putheader("Content-Type","application/x-www-form-urlencoded")
        conn.putheader("Content-Length","0")
        conn.putheader("Content-Length","1")
        conn.endheaders()
        assert conn.getresponse().status==400
        conn.close()
        def asset(name, allowed=True):
            conn=http.client.HTTPConnection("127.0.0.1",server.server_port,timeout=10)
            TestHandler.peer="172.30.32.2" if allowed else "127.0.0.1"
            conn.request("GET","/"+name)
            response=conn.getresponse()
            raw=response.read()
            conn.close()
            if not allowed:
                assert response.status==403
                return
            assert response.status==200 and len(raw)==int(response.getheader("Content-Length"))
            assert response.getheader("Content-Type")==m["BRAND_FILES"]["/"+name]
            assert raw==Path(__file__).with_name(name).read_bytes()
            return raw
        # The only script opens the item chosen in a Home Assistant notification; nothing else may run.
        conn=http.client.HTTPConnection("127.0.0.1",server.server_port,timeout=10)
        TestHandler.peer="172.30.32.2"
        conn.request("GET","/",headers=admin)
        response=conn.getresponse()
        policy,markup=response.getheader("Content-Security-Policy"),response.read().decode()
        conn.close()
        inline=re.findall(r"<script>(.*?)</script>",markup,re.S)
        assert len(inline)==1 and "script-src '"+m["OPEN_SCRIPT_HASH"]+"'" in policy and "unsafe-inline'; form" in policy
        assert m["OPEN_SCRIPT_HASH"]=="sha256-"+__import__("base64").b64encode(__import__("hashlib").sha256(inline[0].encode()).digest()).decode()
        class FakeSupervisor:
            slug="abc_hacze_scutelis"
            status=200
            def __init__(self,*_,**__): pass
            def request(self,*_,**__): pass
            def getresponse(self): return self
            def read(self): return json.dumps({"data":{"slug":self.slug}}).encode()
            def close(self): pass
        __import__("os").environ["SUPERVISOR_TOKEN"]="fixture"
        assert m["self_slug"](FakeSupervisor)=="abc_hacze_scutelis"
        # Test notification: administrators only, and the page says how it ended.
        g=m["page"].__globals__
        page_token=re.search(r'name="alert_token" value="([a-f0-9]{64})"',markup).group(1)
        real_post,posted=g["core_post"],[]
        g["core_post"]=lambda path,payload: posted.append((path,payload)) or len(posted)<2
        g["APP"]["slug"]="abc_x"
        go=lambda **more: request("POST",dict({"alert_token":page_token,"back":"history"},**more),path="/notify-test")
        assert request("POST",{"alert_token":page_token,"back":"history"},path="/notify-test",identity=user)[0]==403
        assert go(alert_token="0"*64)[0]==403 and go(back="//x")[0]==400 and not posted
        assert go()[0]==303 and "Toto je skúška" in posted[0][1]["message"] and "(/app/abc_x/test)" in posted[0][1]["message"]
        assert go(back="devices")[0]==303
        g["core_post"],g["APP"]["slug"]=real_post,None
        assert "Skúšobné upozornenie odoslané" in request(path="/?av=important&ok=3")[1]
        assert "upozornenie neprijal" in request(path="/?dv=all&ok=4")[1] and "priviedlo sem" in request(path="/?av=important&ok=5")[1]
        assert "Test notification sent" in request(path="/?av=important&ok=3",language="en-US")[1]
        assert request(path="/?av=important&ok=zz")[0]==200
        # Names: Home Assistant first, then the local DNS, and nothing when neither answers.
        real_ask,real_dns=g["home_socket"],g["names"].dns
        g["home_socket"]=lambda *_: {"add":[{"mac_address":"00:00:5E:00:53:41","hostname":"xboxone"},{"hostname":None}]}
        g["names"].dns=lambda ip: "tv" if ip=="192.168.50.42" else None
        network={"192.168.50.41":"00:00:5e:00:53:41","192.168.50.42":"00:00:5e:00:53:42","192.168.50.43":"00:00:5e:00:53:43"}
        assert m["network_hosts"](network)=={"00:00:5e:00:53:41":"xboxone","00:00:5e:00:53:42":"tv"}
        g["home_socket"]=lambda *_: [{"notification_id":"hacze_scutelis_new"}]
        assert m["notice_shown"]() is True
        g["home_socket"]=lambda *_: []
        assert m["notice_shown"]() is False
        g["home_socket"]=lambda *_: None
        assert m["notice_shown"]() is None and "00:00:5e:00:53:41" not in m["network_hosts"](network)
        g["home_socket"],g["names"].dns=real_ask,real_dns
        FakeSupervisor.slug="x](http://y)"
        assert m["self_slug"](FakeSupervisor) is None and m["app_link"]("/device/x") is None
        del __import__("os").environ["SUPERVISOR_TOKEN"]
        asset("logo-sk.svg",False)
        assert asset("favicon.ico").startswith(b"\x00\x00\x01\x00")
        assert struct.unpack(">II",asset("icon.png")[16:24])==(512,512)
        assert asset("logo.png")==asset("logo-en.png")
        for lang,subtitle,motto in (("sk","Inteligentná ochrana siete","Tvoja sieť. Tvoj štít."),
                                    ("en","Intelligent Network Defense","Your Network. Your Shield.")):
            assert struct.unpack(">II",asset("logo-"+lang+".png")[16:24])==(1600,960)
            logo=ET.fromstring(asset("logo-"+lang+".svg"))
            assert logo.get("viewBox")=="0 0 1600 960"
            assert len(logo.findall(".//{*}circle"))==7
            assert {part.get("aria-label") for part in logo.iter() if part.get("aria-label")}=={
                "HACZE","hacze.com","SCUTELIS",subtitle,"scutelis.com",motto}
        assert "./logo-en.svg" in request(language="de-DE")[1]
        code,body=request()
        assert code==200 and "Nastavenia" in body
        assert "<title>HACZE SCUTELIS</title>" in body and "Inteligentná ochrana siete" in body
        assert "./logo-sk.svg" in body and "./logo-sk.png" in body and "./favicon.ico" in body
        assert "Tvoja sieť. Tvoj štít." in body
        assert 'data-theme="auto"' in body and "prefers-color-scheme:dark" in body
        assert "fixture-private-key" not in body
        def token(markup):
            tokens=re.findall(r'name="token" value="([a-f0-9]{64})"',markup)
            assert len(set(tokens))==1  # the first steps and the settings share one token
            return tokens[0]
        def snapshot():
            return {f.relative_to(root):(f.read_bytes(),f.stat().st_mtime_ns) for f in root.rglob("*") if f.is_file()}
        def read_only(identity,logo):
            for path in ("/","/?rule_search=42"):
                code,html=request(identity=identity,path=path)
                assert code==200 and 'id="status"' in html and 'id="history"' in html
                assert 'method="post"' not in html and 'name="token"' not in html
                assert 'name="feed"' not in html and 'name="interface"' not in html
                assert 'name="theme"' not in html and 'name="language"' not in html
                assert logo in html and "fixture-private-key" not in html
        csrf=token(body)
        foreign=token(request(identity=other)[1])
        assert csrf!=foreign
        ips_token=hmac.new(m["CSRF_KEY"],("ips:"+admin["X-Remote-User-Id"]).encode(),"sha256").hexdigest()
        assert ips_token!=csrf and ips_token not in body
        fields={"token":csrf,"language":"en","interface":"auto","feed":"et/open","extra":["oisf/trafficid"],"interval":"12"}
        def denied_cases(logo):
            before=snapshot()
            proposed=dict(fields,interval="22",theme="dark",language="en",extra=["abuse.ch/feodotracker"])
            for headers in (user,{},{"X-Remote-User-Groups":"system-admin"},
                            {**admin,"X-Remote-User-Id":"invalid"},
                            {**admin,"x-remote-user-id":"b"*32},
                            {**user,"x-remote-user-groups":"system-admin"},
                            {**user,"X-Forwarded-For":"172.30.32.2","X-Forwarded-Groups":"system-admin"}):
                read_only(headers,logo)
                assert request("POST",proposed,identity=headers)[0]==403
                assert snapshot()==before
            assert request("POST",proposed,identity=other)[0]==403
            assert request("POST",proposed,allowed=False,identity={**admin,"X-Forwarded-For":"172.30.32.2"})[0]==403
            for bad in ("bad","",foreign,ips_token,"č"):
                assert request("POST",dict(proposed,token=bad))[0]==403
            assert request("POST",dict(proposed,token=[csrf,""]))[0]==400
            assert request("POST",{k:v for k,v in proposed.items() if k!="token"})[0]==403
            TestHandler.ips_trusted_supervisor=False
            try:
                read_only(admin,logo)
                assert request("POST",proposed)[0]==403
            finally:
                TestHandler.ips_trusted_supervisor=True
            assert snapshot()==before
        (root/"status").mkdir(exist_ok=True)
        (root/"status/interface-selection").write_text("previous-card\n")
        denied_cases("./logo-sk.svg")
        assert request("POST",dict(fields,interval="1"))[0]==400
        assert request("POST",dict(fields,live_capture="true"))[0]==400
        assert not (root/"status/feed-settings.json").exists()
        assert request("POST",fields)[0]==303
        assert (root/"status/interface-selection").read_text().strip()=="auto"
        english=request()[1]
        assert "Settings" in english and "Your Network. Your Shield." in english
        assert "./logo-en.svg" in english and "./logo-en.png" in english
        assert request("POST",dict(fields,language="sk"))[0]==303
        assert "./logo-sk.svg" in request(language="en-US")[1]
        for theme in ("dark","light","auto"):
            assert request("POST",dict(fields,theme=theme))[0]==303
            assert f'data-theme="{theme}"' in request()[1]
            assert (root/"status/theme").read_text().strip()==theme
        assert request("POST",dict(fields,theme="invalid"))[0]==400
        assert (root/"status/theme").read_text().strip()=="auto"
        denied_cases("./logo-en.svg")
        saved=json.loads((root/"status/feed-settings.json").read_text())
        assert saved=={"rule_feed":"et/open","additional_sources":["oisf/trafficid"],"update_interval_hours":12}
        assert "fixture-private-key" not in json.dumps(saved)
        assert json.loads((root/"options.json").read_text())["live_capture"] is False
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=5)
print("HACZE_SCUTELIS_WEB_WITHOUT_MQTT_TEST_PASSED")
