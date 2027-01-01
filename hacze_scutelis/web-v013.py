"""Local HA ingress dashboard. No direct external port or capture control."""
import base64
import hashlib
import html
import hmac
import http.client
import socket
import subprocess
import json
import os
import re
import runpy
import secrets
import signal
from http.server import BaseHTTPRequestHandler, HTTPServer
import time
from concurrent.futures import ThreadPoolExecutor, wait
import threading
from pathlib import Path
from urllib.parse import parse_qs, urlencode, urlsplit

VERSION = "0.23.0"  # of the running code; the status file can still be from the previous one
ROOT = Path("/data")
HERE = Path(__file__).parent
BRAND_FILES = {
    "/logo-en.svg": "image/svg+xml", "/logo-sk.svg": "image/svg+xml",
    "/logo-en.png": "image/png", "/logo-sk.png": "image/png",
    "/logo.png": "image/png", "/icon.png": "image/png", "/favicon.ico": "image/x-icon",
}
preflight = runpy.run_path(str(HERE / "live-preflight-v013.py"))
Selection = runpy.run_path(str(HERE / "interface-selection-v013.py"))["Selection"]
CSRF_KEY = secrets.token_bytes(32)
AUTH_MODULE = Path("/opt/hacze_scutelis/ips/ips-ingress-auth.py") if HERE == Path("/") else HERE / "ips-ingress-auth.py"
principal = runpy.run_path(str(AUTH_MODULE))["principal"]
feeds = runpy.run_path(str(HERE / "feed-settings-v013.py"))
validate_feeds = runpy.run_path(str(HERE / "rule-sources-v013.py"))["options"]
resolve_language = runpy.run_path(str(HERE / "language-v013.py"))["resolve"]
alert_view = runpy.run_path(str(HERE / "alert-view-v017.py"))
device_names = runpy.run_path(str(HERE / "device-names-v017.py"))
network_scanner = runpy.run_path(str(HERE / "scanner-v018.py"))

def load(path):
    try:
        value = json.loads(path.read_text())
        return value if isinstance(value, dict) else {}
    except (OSError, ValueError):
        return {}

def changed_sids(before,after):
    if not isinstance(before,dict) or not isinstance(after,dict):
        return None
    if "unknown" in (before["policy_state"],after["policy_state"]):
        return None
    a,b=(s.get("approved_rules") or {} for s in (before,after))
    changed={sid for sid in a.keys()|b.keys() if a.get(sid)!=b.get(sid)}
    def keys(status):
        return {(r["sid"],r["ip"],r["reason"]) for r in status.get("active_exceptions") or []}
    for sid,_,_ in keys(before)^keys(after):
        changed.update(a.keys()|b.keys() if sid is None else [sid])
    return sorted(changed)

def home_states():
    token=os.environ.get("SUPERVISOR_TOKEN")
    if not token:
        return []
    connection=SupervisorHTTP("supervisor",timeout=2)
    try:
        connection.request("GET","/core/api/states",headers={"Authorization":"Bearer "+token})
        response=connection.getresponse()
        if response.status!=200:
            return []
        raw=response.read(16*1024**2+1)
        return json.loads(raw) if len(raw)<=16*1024**2 else []
    except (OSError,ValueError,http.client.HTTPException):
        return []
    finally:
        connection.close()

def home_devices():
    """What Home Assistant knows about its devices (read only template)."""
    token=os.environ.get("SUPERVISOR_TOKEN")
    if not token:
        return None
    connection=SupervisorHTTP("supervisor",timeout=8)
    try:
        connection.request("POST","/core/api/template",body=json.dumps({"template":network_scanner["TEMPLATE"]}),
            headers={"Authorization":"Bearer "+token,"Content-Type":"application/json"})
        response=connection.getresponse()
        if response.status!=200:
            return None
        raw=response.read(4*1024**2+1)
        return json.loads(raw) if len(raw)<=4*1024**2 else None
    except (OSError,ValueError,http.client.HTTPException):
        return None
    finally:
        connection.close()

# Where this app lives in Home Assistant; learned from Supervisor at start.
APP = {"slug": None}

def app_link(place):
    """Address of a place in this app inside Home Assistant, for links in notifications."""
    return "/app/"+APP["slug"]+place if APP["slug"] else None

# Home Assistant opens an app at its first page and hands over the rest of the address in a message.
# https://github.com/home-assistant/frontend/blob/dev/src/panels/app/ha-panel-app.ts
OPEN_SCRIPT = (
    'if(parent!==window){addEventListener("message",v=>{'
    'const d=v.data;if(v.source!==parent||v.origin!==location.origin||!d||d.type!=="home-assistant/properties"||!d.route)return;'
    'const p=String(d.route.path||""),b=String(d.route.prefix||"");let m,u;'
    'if(m=/^\\/device\\/((?:[0-9a-f]{2}-){5}[0-9a-f]{2})$/.exec(p))u="./?dv=all&do="+encodeURIComponent(m[1].replaceAll("-",":"))+"#devices";'
    'else if(m=/^\\/alert\\/([0-9]{1,10})\\/([0-9a-f.:]{2,45}|-)\\/([0-9a-f.:]{2,45}|-)$/.exec(p))'
    'u="./?av=high&ap=7d&ao="+encodeURIComponent(m.slice(1).map(x=>x==="-"?"":x).join("|"))+"#history";'
    'else if(p==="/test")u="./?av=important&ok=5#history";'
    'if(!u||!/^\\/[a-z0-9_\\/-]+$/.test(b))return;'
    'parent.postMessage({type:"home-assistant/navigate",path:b,options:{replace:true}},location.origin);location.replace(u)});'
    'parent.postMessage({type:"home-assistant/subscribe-properties"},location.origin)}')
OPEN_SCRIPT_HASH = "sha256-"+base64.b64encode(hashlib.sha256(OPEN_SCRIPT.encode()).digest()).decode()

addresses = runpy.run_path(str(HERE / "addresses-v020.py"))
visibility = runpy.run_path(str(HERE / "visibility-v022.py"))
guide = runpy.run_path(str(HERE / "setup-guide-v022.py"))
names = device_names["Names"](home_states, inventory=network_scanner["names_by_ip"], hosts=network_scanner["hosts_by_ip"],
    holders=lambda root: {ip:spans[-1][0] for ip,spans in addresses["History"](root).data.items()})

def people():
    """Name of every known device by its hardware address."""
    return {**network_scanner["names_by_mac"](ROOT),**device_names["read_devices"](ROOT)}

observer = addresses["Observer"]()

def follow_addresses():
    """Remember who has which address, from the neighbours this computer already knows. Sends nothing."""
    try:
        network=network_scanner["home_network"]()
        found=network_scanner["neighbours"](network["interface"],network["network"])
        if network.get("mac"):
            found[network["address"]]=network["mac"]
        for ip,mac,first in observer.observe(ROOT,found,network["address"]):
            names.forget(ip)
            if first:
                device_names["bind"](ROOT,ip,mac)
                alert_view["bind_hidden"](ROOT,ip,mac)
    except Exception:  # without it the list shows addresses only
        pass
home_ask = runpy.run_path(str(HERE / "home-socket-v020.py"))["ask"]

def home_socket(command, event=False):
    """Read only question over the WebSocket API of Home Assistant; None without an answer."""
    token=os.environ.get("SUPERVISOR_TOKEN")
    if not token:
        return None
    def connect():
        connection=SupervisorHTTP("supervisor",timeout=5)
        connection.connect()
        return connection.sock
    return home_ask(connect,token,command,event)

def network_hosts(found):
    """Names of devices in the network: what Home Assistant heard from DHCP, else the local DNS."""
    answer=home_socket("dhcp/subscribe_discovery",True)
    heard={}
    for item in (answer.get("add") if isinstance(answer,dict) else None) or []:
        if isinstance(item,dict) and isinstance(item.get("hostname"),str):
            heard[str(item.get("mac_address","")).lower()]=item["hostname"]
    result={mac:heard[mac] for mac in found.values() if heard.get(mac)}
    asked={mac:ip for ip,mac in found.items() if mac not in result}
    pool=ThreadPoolExecutor(max_workers=16)
    waiting={pool.submit(names.dns,ip):mac for mac,ip in list(asked.items())[:256]}
    done,_=wait(waiting,timeout=6)
    pool.shutdown(wait=False,cancel_futures=True)
    for future in done:
        if not future.exception() and future.result():
            result[waiting[future]]=future.result()
    return result

NEW_DEVICES="hacze_scutelis_new"

def notice_shown():
    """True or False when Home Assistant says whether the notification is still there, otherwise None."""
    answer=home_socket("persistent_notification/get")
    return any(isinstance(n,dict) and n.get("notification_id")==NEW_DEVICES for n in answer) if isinstance(answer,list) else None

def core_post(path, payload):
    """Returns whether Home Assistant accepted it."""
    token=os.environ.get("SUPERVISOR_TOKEN")
    if not token:
        return False
    connection=SupervisorHTTP("supervisor",timeout=5)
    try:
        connection.request("POST","/core/api/"+path,body=json.dumps(payload),
            headers={"Authorization":"Bearer "+token,"Content-Type":"application/json"})
        response=connection.getresponse()
        response.read(65536)
        return response.status in (200,201)
    except (OSError,ValueError,http.client.HTTPException):
        return False
    finally:
        connection.close()

def announce_devices(message, events):
    """Tell Home Assistant about devices that were not in the network before."""
    core_post("services/persistent_notification/create",{"title":"HACZE SCUTELIS","message":message,
        "notification_id":NEW_DEVICES})
    for event in events:
        core_post("events/hacze_scutelis_new_device",event)

listener = runpy.run_path(str(HERE / "listener-v023.py"))["Listener"](network_scanner["home_network"])
scanner = network_scanner["Scanner"](home_devices, announce=announce_devices, link=app_link, heard=listener.heard,
    hosts=network_hosts, shown=notice_shown,
    dismiss=lambda: core_post("services/persistent_notification/dismiss",{"notification_id":NEW_DEVICES}))
notifier = runpy.run_path(str(HERE / "notify-v020.py"))
dates = runpy.run_path(str(HERE / "dates-v020.py"))
localize = runpy.run_path(str(HERE / "localize-v020.py"))["localize"]

def announce_alerts(message, events):
    core_post("services/persistent_notification/create",{"title":"HACZE SCUTELIS","message":message,
        "notification_id":"hacze_scutelis_alert_"+str(int(time.time()))})
    for event in events:
        core_post("events/hacze_scutelis_high_alert",event)

def diagnostics(root,status):
    import hashlib
    import shutil
    def digest(path):
        if path.is_symlink() or not path.is_file() or path.stat().st_size>128*1024**2:
            raise ValueError()
        with path.open("rb") as stream:
            return hashlib.file_digest(stream,"sha256").hexdigest()
    unknown="Neznáme / Unknown"
    comparison=unknown
    if status["process"]["state"]=="running":
        try:
            comparison=("Zhodné / Same" if digest(root/"rules/suricata.rules")==digest(root/"ips-runtime/source.rules")
                        else "Rozdielne / Different")
        except (OSError,ValueError):
            pass
    history=load(root/"ips-history/health.json")
    if not isinstance(history,dict) or type(history.get("time")) not in (int,float) or not 0<=time.time()-history["time"]<=90:
        history={}
    try:
        free=shutil.disk_usage(root).free//1048576
    except OSError:
        free=unknown
    info=load(root/"status/status.json")
    attempt=load(root/"update/attempt.json")
    outcomes={"validation_failed":"Validácia zlyhala / Validation failed",
              "rolled_back":"Reload zlyhal, návrat potvrdený / Reload failed, rollback confirmed",
              "rollback_failed":"Návrat nepotvrdený / Rollback failed",
              "unknown":"Stav nepotvrdený / Unconfirmed","applied":"Aplikovaná / Applied",
              "started":"Spustená detekcia / Detection started","start_failed":"Štart zlyhal / Start failed",
              "deactivated":"Blokovanie vypnuté / Blocking off","idle":"Bez zmeny / Idle"}
    rows=[("Proces / Engine",status["process"]["state"]),("Exit",status["process"].get("exit_code")),
          ("Politika / Policy",status.get("policy_state",unknown)),
          ("Posledná operácia / Last operation",outcomes.get(status.get("policy_outcome"),unknown)),
          ("Posledné uloženie / Last save",status.get("last_save",unknown)),
          ("Aktívne SID / Active SIDs",", ".join(map(str,sorted(status["approved_rules"]))) or "—" if isinstance(status.get("approved_rules"),dict) else unknown),
          ("Voľné MiB / Free MiB",free),("História a rotácia / History and rotation",history.get("state",unknown)),
          ("Zápis pozastavený / Logging paused",history.get("paused",unknown)),
          ("Pokus o aktualizáciu / Update attempt",str(attempt.get("state",unknown))+" "+str(attempt.get("time",""))),
          ("Posledná úspešná aktualizácia / Last successful update",info.get("last_rule_update") or unknown),
          ("Feed a aktívna snímka / Feed vs active snapshot",comparison)]
    return "<h3>Diagnostika IPS / IPS diagnostics</h3><table>"+"".join(
        "<tr><th>"+label+"</th><td>"+html.escape(str(value if value is not None else "—"))+"</td></tr>"
        for label,value in rows)+"</table>"

def audit_ips(root, actor, action, result, before=None, after=None):
    """Bounded local audit, never block emergency actions on storage errors."""
    import datetime
    import stat
    import shutil
    path=Path(root)/"status/ips-audit.jsonl"
    try:
        if shutil.disk_usage(root).free<5*1024**3:
            return False
        path.parent.mkdir(parents=True,exist_ok=True)
        record={"time":datetime.datetime.now(datetime.timezone.utc).isoformat(),
                "actor":actor,"action":action,"result":result,
                "before":before.get("policy_state") if isinstance(before,dict) else before,
                "after":after.get("policy_state") if isinstance(after,dict) else after,
                "changed_sids":changed_sids(before,after),
                "outcome":after.get("policy_outcome") if isinstance(after,dict) and before.get("policy_revision")!=after.get("policy_revision") else None}
        raw=(json.dumps(record,ensure_ascii=True,separators=(",",":"))+"\n").encode()
        if len(raw)>4096:
            return False
        fd=os.open(path,os.O_WRONLY|os.O_APPEND|os.O_CREAT|os.O_NOFOLLOW|os.O_NONBLOCK,0o600)
        try:
            info=os.fstat(fd)
            if not stat.S_ISREG(info.st_mode):
                return False
            if info.st_size+len(raw)>1024*1024:
                os.close(fd)
                fd=None
                os.replace(path,path.with_suffix(".previous"))
                fd=os.open(path,os.O_WRONLY|os.O_APPEND|os.O_CREAT|os.O_NOFOLLOW|os.O_NONBLOCK,0o600)
            os.write(fd,raw)
        finally:
            if fd is not None:
                os.close(fd)
        return True
    except OSError:
        return False

def audit_view(root):
    path=Path(root)/"status/ips-audit.jsonl"
    rows=[]
    for item in (path,path.with_suffix(".previous")):
        try:
            if item.is_symlink() or not item.is_file() or item.stat().st_size>1024*1024:
                continue
            for line in reversed(item.read_text().splitlines()):
                try:
                    row=json.loads(line)
                    if isinstance(row,dict):
                        rows.append(row)
                except ValueError:
                    continue
                if len(rows)>=50:
                    break
        except (OSError,UnicodeError):
            continue
        if len(rows)>=50:
            break
    e=lambda value:html.escape(str(value),quote=True)
    return "<h3>Audit IPS</h3><p>Posledných 50 zásahov / Last 50 actions</p><table><tr><th>Time</th><th>Admin ID</th><th>Action</th><th>HTTP</th><th>Pred / Before</th><th>Po / After</th><th>SID Δ</th><th>Výsledok / Outcome</th></tr>"+"".join("<tr>"+"".join("<td>"+e(row.get(k,""))+"</td>" for k in ("time","actor","action","result","before","after","changed_sids","outcome"))+"</tr>" for row in rows)+"</table>"

CONTACTS = (("General inquiries","Všeobecné otázky","info@scutelis.com","mailto:info@scutelis.com"),
    ("Technical support","Technická podpora","support@scutelis.com","mailto:support@scutelis.com"),
    ("Security & vulnerability reporting","Hlásenie bezpečnosti a zraniteľností","security@scutelis.com","mailto:security@scutelis.com"),
    ("Website","Web","https://scutelis.com","https://scutelis.com"))
SHIELD = ('<svg width="40" height="46" viewBox="0 0 40 46" fill="none" stroke="currentColor" stroke-width="2" aria-hidden="true">'
    '<path d="M2 8 L20 1 L38 8 L35 28 Q31 38 20 45 Q9 38 5 28 Z"/>'
    '<path d="M20 10 L29 16 L29 27 L20 33 L11 27 L11 16 Z M20 10 L20 33 M11 16 L29 27 M29 16 L11 27"/></svg>')
STYLE = (':root{color-scheme:light;--bg:#f2f5f8;--panel:#fff;--bar:#fff;--fg:#1c2833;--muted:#52606d;--line:#d5dde5;--input:#fff;--accent:#12628c;--high:#a3261a;--medium:#7a5200;--good:#155c36;--goodbg:#e1f3e8}'
    'html[data-theme=dark]{color-scheme:dark;--bg:#111315;--panel:#1c1f23;--bar:#16191c;--fg:#e8eaed;--muted:#a3aab2;--line:#2c3035;--input:#26292e;--accent:#4a9cc7;--high:#ff8a75;--medium:#f2c265;--good:#7ee2a8;--goodbg:#12301f}'
    '@media(prefers-color-scheme:dark){html[data-theme=auto]{color-scheme:dark;--bg:#111315;--panel:#1c1f23;--bar:#16191c;--fg:#e8eaed;--muted:#a3aab2;--line:#2c3035;--input:#26292e;--accent:#4a9cc7;--high:#ff8a75;--medium:#f2c265;--good:#7ee2a8;--goodbg:#12301f}}'
    'body{font:15px system-ui,sans-serif;margin:0;color:var(--fg);background:var(--bg)}a{color:var(--accent)}'
    'header{display:flex;flex-wrap:wrap;justify-content:space-between;align-items:center;gap:8px;padding:0 24px;background:var(--bar);border-bottom:1px solid var(--line)}'
    'nav{display:flex;flex-wrap:wrap}nav a{padding:22px 14px 19px;color:var(--muted);font-weight:600;text-decoration:none;border-bottom:3px solid transparent}'
    '.contact{margin:0 0 0 auto;display:flex;align-items:center;gap:12px;padding:10px 0;background:none;border:0;color:inherit;cursor:pointer}'
    '.contact svg{color:var(--accent)}.name{display:flex;flex-direction:column;align-items:flex-end}.name b{letter-spacing:5px;font-size:18px}.name small{color:var(--muted)}'
    '.card{position:fixed;inset:70px 16px auto auto;margin:0;max-height:calc(100vh - 90px);overflow:auto;box-sizing:border-box;color:var(--fg);width:min(360px,calc(100% - 32px));padding:16px;background:var(--panel);border:2px solid var(--accent);border-radius:10px}.card img{display:block;width:100%;height:auto;margin-bottom:8px}.card p{margin:10px 0 0}.card small{display:block;color:var(--muted)}'
    'main{max-width:1216px;margin:0 auto;padding:8px 24px 40px}'
    '.tab{display:none;scroll-margin-top:200px}.tab:target,.tab:has(:target),main:not(:has(.tab:target,.tab :target)) #overview{display:block}'
    'body:not(:has(.tab:target,.tab :target)) a[href="#overview"],body:has(#overview:target) a[href="#overview"],body:has(#devices:target) a[href="#devices"],body:has(#history:target) a[href="#history"],body:has(#rules:target) a[href="#rules"],body:has(#ips:target,#ips :target) a[href="#ips"],body:has(#settings:target) a[href="#settings"]{color:var(--fg);border-bottom-color:var(--accent)}'
    'section.box,.stat{background:var(--panel);border:1px solid var(--line);border-radius:8px;padding:18px;margin:16px 0;min-width:0}'
    '.grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(220px,1fr));gap:16px;margin:16px 0}.grid.wide{grid-template-columns:repeat(auto-fit,minmax(min(360px,100%),1fr))}.grid>*,.grid>a>.stat{margin:0!important}.steps>li{margin:12px 0}.steps p{margin:6px 0}.source{padding:12px 0;border-top:1px solid var(--line)}.source>p{margin:4px 0}details li{margin:8px 0}'
    '.stat strong{display:block;font-size:30px}.stat svg{width:100%;height:44px;fill:var(--accent)}.stat.high{color:var(--high)}.stat.high svg{fill:var(--high)}.stat strong{color:var(--fg)}'
    '.pill{display:inline-block;padding:6px 12px;border-radius:20px;background:var(--goodbg);color:var(--good);font-weight:600}.muted{color:var(--muted)}.pill.off{background:var(--input);color:var(--high);border:1px solid var(--high)}'
    'label{display:block;margin:12px 0 4px}select,button,input{font:inherit;color:var(--fg);background:var(--input);border:1px solid var(--line);border-radius:6px;padding:9px;max-width:100%;box-sizing:border-box}button{margin-top:16px}'
    'table{width:100%;border-collapse:collapse}th,td{text-align:left;padding:10px;border-bottom:1px solid var(--line)}td{overflow-wrap:anywhere}.scroll{overflow-x:auto}progress{width:100%;accent-color:var(--accent)}summary{cursor:pointer}'
    '.filters{display:flex;flex-wrap:wrap;gap:8px}.filters input{flex:1;min-width:200px}.filters button{margin:0}'
    '.chips{display:flex;flex-wrap:wrap;gap:8px}.chips a{padding:8px 14px;border-radius:20px;border:1px solid var(--line);color:var(--fg);text-decoration:none}.chips a.on{border-color:var(--accent);font-weight:600}'
    '.alert{display:grid;grid-template-columns:110px 90px 1fr minmax(160px,auto) 70px;gap:12px;align-items:center;width:100%;margin:0;padding:14px 0;text-align:left;background:none;border:0;border-top:1px solid var(--line);border-radius:0;cursor:pointer}.alert:hover{background:var(--input)}'
    '.detail{color:var(--fg);background:var(--panel);border:2px solid var(--accent);border-radius:10px;padding:16px 20px 20px;box-sizing:border-box;width:min(760px,calc(100% - 24px));max-height:calc(100vh - 40px);overflow:auto;overflow-wrap:anywhere}.detail::backdrop{background:rgba(0,0,0,.55)}.detail .head{display:flex;justify-content:space-between;align-items:center;gap:12px}.detail .head button{margin:0}'
    '.alert .when{color:var(--muted)}.alert .title{font-weight:600;overflow-wrap:anywhere}.alert .count{text-align:right}.alert.high .level{color:var(--high)}.alert.medium .level{color:var(--medium)}.alert.low .level{color:var(--muted)}'
    'button:active{transform:translateY(2px);border-color:var(--accent);background:var(--line)}button:disabled{opacity:.6;cursor:wait}'
    '.spinner{display:inline-block;width:14px;height:14px;margin-right:8px;vertical-align:-2px;border:2px solid var(--line);border-top-color:var(--accent);border-radius:50%;animation:spin .8s linear infinite}@keyframes spin{to{transform:rotate(360deg)}}'
    '.level.new{color:var(--accent);font-weight:600}.device .level{color:var(--good)}.device .level.new{color:var(--accent)}.device .level.off{color:var(--muted)}.detail th{width:40%}@media(min-width:701px){.alert.device{grid-template-columns:110px 130px 1fr 320px 130px}.device .who{text-align:right}}'
    '.explain{display:grid;grid-template-columns:repeat(auto-fit,minmax(220px,1fr));gap:16px;margin-top:12px}.explain p{margin:6px 0 0}.detail button{margin-top:8px}.rename{display:flex;flex-wrap:wrap;gap:8px;align-items:center;margin-top:8px}.rename input[type=text]{flex:1;min-width:180px;max-width:320px}.rename button{margin:0}.request code{overflow-wrap:anywhere}.schedule{align-items:center}.schedule button{margin:0}.actions{display:flex;flex-wrap:wrap;gap:8px}.actions form{margin:0}.done{color:var(--good);font-weight:600}.suspect,.device .level.suspect{color:var(--high);font-weight:600}.result{border:2px solid var(--accent);border-radius:10px;padding:14px;margin:12px 0}.result p{margin:8px 0}'
    '@media(max-width:700px){header{padding:0 12px}nav a{padding:14px 8px 11px}.name small{display:none}.name b{font-size:15px}main{padding-left:0;padding-right:0}.alert{grid-template-columns:1fr auto;gap:4px 12px}.alert .level{grid-row:1;grid-column:1}.alert .when{grid-row:1;grid-column:2}.alert .title{grid-column:1/-1}.alert .who{grid-column:1}.alert .count{grid-column:2}nav a{padding:12px 4px 9px;font-size:13px}}')

def bars(values, label):
    """Inline SVG bar chart; no scripts and no external files."""
    top=max(values) or 1
    rects="".join('<rect x="%d" y="%.1f" width="6" height="%.1f"/>' % (i*8, 44-h, h)
        for i,h in enumerate((max(2,v*44/top) if v else 1) for v in values))
    return '<svg viewBox="0 0 192 44" preserveAspectRatio="none" role="img" aria-label="'+html.escape(label,quote=True)+'">'+rects+'</svg>'

def log_usage(root):
    used=sum(p.stat().st_size for p in (Path(root)/"logs").rglob("*") if p.is_file() and not p.is_symlink())
    return used, runpy.run_path(str(HERE / "storage-guard-v011.py"))["log_limit"](root)

def settings(accept_language=""):
    opts = feeds["effective"](ROOT / "options.json")
    lang = Selection(ROOT / "status/language", opts.get("language", "auto")).read()
    opts["language_preference"] = lang if lang in ("auto", "en", "sk") else "auto"
    opts["language"] = resolve_language(opts["language_preference"], accept_language)
    sel = Selection(ROOT / "status/interface-selection", opts.get("capture_interface", "auto"))
    return opts, sel

def ips_panel(t, e, reader=None):
    try:
        if reader is None:
            reader = runpy.run_path("/opt/hacze_scutelis/ips/ips-inventory.py")["inventory"]
        inventory = reader()
        rows = "".join("<tr><td>"+e(name)+"</td><td>"+e(item["mtu"])+"</td><td>"+e(t("Unverified","Neoverené"))+"</td></tr>" for name,item in sorted(inventory.items()) if item["physical"])
        if not rows:
            return "<p>"+t("No physical interfaces","Žiadne fyzické rozhrania")+"</p>"
        return "<table><tr><th>"+t("Interface","Rozhranie")+"</th><th>MTU</th><th>"+t("IPS approval","Schválenie IPS")+"</th></tr>"+rows+"</table>"
    except subprocess.TimeoutExpired:
        reason=t("Inventory timed out","Časový limit diagnostiky")
    except subprocess.CalledProcessError:
        reason=t("Network query failed","Zlyhal sieťový dotaz")
    except OSError:
        reason=t("Inventory files unavailable","Diagnostické súbory nedostupné")
    except (ValueError, KeyError, TypeError, AttributeError):
        reason=t("Invalid inventory data","Neplatné diagnostické údaje")
    return "<p>"+e(reason)+"</p>"

def ips_runtime_panel(t,e,reader=None):
    """Read-only readiness, never expose options or enable activation."""
    try:
        if reader is None:
            readiness=runpy.run_path("/opt/hacze_scutelis/ips/ips-runtime.py")["readiness"]
            reader=lambda: readiness(load(ROOT / "options.json"))
        state=reader()
        reason=state.get("reason","unknown")
        if not isinstance(reason,str):
            reason="unknown"
    except (OSError,ValueError,TypeError,KeyError,AttributeError,RuntimeError,subprocess.SubprocessError):
        reason="unknown"
    return ("<p>"+e(t("IPS activation unavailable","Aktivácia IPS nedostupná"))+
            " — "+e(reason)+"</p><p>"+e(t("Stopping inline capture can interrupt network traffic. Rule deactivation is not physical bypass.","Zastavenie inline zberu môže prerušiť sieťovú prevádzku. Deaktivácia pravidiel nie je fyzický bypass."))+"</p>")

def ips_history_view(query="", root=None):
    try:
        if len(query)>1024:
            raise ValueError("query too long")
        fields=parse_qs(query,keep_blank_values=True,strict_parsing=True,max_num_fields=6) if query else {}
        allowed={"verdict","ip","since","until","severity","signature_id"}
        if set(fields)-allowed or any(len(v)!=1 for v in fields.values()):
            raise ValueError("invalid filters")
        args={k:v[0] for k,v in fields.items() if v[0]}
        for k in ("severity","signature_id"):
            if k in args: args[k]=int(args[k])
        render=runpy.run_path("/opt/hacze_scutelis/ips/ips-history-panel.py")["render"]
        return render((ROOT if root is None else Path(root)) / "ips-history/history.sqlite",**args)
    except (OSError,ValueError,TypeError):
        return "<p>IPS history unavailable / História IPS nedostupná</p>"

def page(accept_language="",history_query="",controls_html="", *, settings_token="", alert_params=("important","","24h"), alert_token="", device_params=("all",""), scan_token="", scan_message="", saved=False):
    opts, sel = settings(accept_language)
    sk = opts["language"] == "sk"
    theme = Selection(ROOT / "status/theme", "auto").read()
    if theme not in ("auto", "light", "dark"):
        theme = "auto"
    def t(en, slovak):
        return slovak if sk else en
    def e(value):
        return html.escape(str(value if value is not None else "—"), quote=True)
    if isinstance(saved,str):
        good,text = {"changed":(True,t("Saved at ","Uložené o ")+dates["clock"](int(time.time()),sk)+"."),
            "tested":(True,t("Test notification sent. Look at the bell in Home Assistant.","Skúšobné upozornenie odoslané. Pozri sa na zvonček v Home Assistante.")),
            "untested":(False,t("Home Assistant did not accept the notification. Try again in a moment.","Home Assistant upozornenie neprijal. Skús to o chvíľu.")),
            "arrived":(True,t("It works. The notification brought you here.","Funguje to. Upozornenie ťa priviedlo sem."))}[saved]
        saved = '<p role="status" class="'+("done" if good else "suspect")+'">'+("✓ " if good else "")+text+'</p>'
    ips_html = ips_panel(t,e) + (controls_html or ips_runtime_panel(t,e))
    verdicts = "".join('<option value="'+v+'">'+t(en,slovak)+'</option>' for v,en,slovak in (
        ("all","All","Všetky"),("blocked","Blocked","Zablokované"),("detected","Detected","Detekované"),("unknown","Unknown","Neznáme")))
    history_form = ('<form method="get" action="./#ips-history"><label>'+t("Verdict","Výsledok")+'<select name="verdict">'+verdicts+'</select></label>'
        '<label>IP<input name="ip" maxlength="64"></label><label>'+t("From (ISO 8601)","Od (ISO 8601)")+'<input name="since" maxlength="40"></label>'
        '<label>'+t("Until (ISO 8601)","Do (ISO 8601)")+'<input name="until" maxlength="40"></label>'
        '<label>'+t("Severity","Závažnosť")+'<input type="number" name="severity" min="1" max="4"></label>'
        '<label>SID<input type="number" name="signature_id" min="1" max="4294967295"></label><button type="submit">'+t("Filter","Filtrovať")+'</button></form>')
    ips_html = localize(ips_html, sk)
    ips_history_html=history_form+localize(ips_history_view(history_query), sk)
    net = preflight["check"](dict(opts, capture_interface=sel.read()))
    status = load(ROOT / "status/status.json")
    capture = runpy.run_path(str(HERE / "capture-status-v013.py"))["read"](ROOT)
    metrics = runpy.run_path(str(HERE / "capture-metrics-v014.py"))["read"](ROOT, capture["live_capture"])
    events = load(ROOT / "events/status.json")
    rules = runpy.run_path(str(HERE / "rule-status-v013.py"))["RuleStatus"]().read(ROOT / "rules")
    choices = sel.choices(net["interfaces"])
    if sel.read() not in choices:
        choices.append(sel.read())
    options = "".join('<option value="'+e(c)+'"'+(" selected" if c==sel.read() else "")+'>'+e(t("Automatic","Automaticky") if c=="auto" else c)+'</option>' for c in choices)
    primary = "".join('<option value="'+e(v)+'"'+(" selected" if opts.get("rule_feed","et/open")==v else "")+'>'+e(v)+'</option>' for v in ("et/open","et/pro"))
    extras = "".join('<label><input type="checkbox" name="extra" form="settings-form" value="'+e(v)+'"'+(" checked" if v in opts.get("additional_sources",[]) else "")+'> '+e(v)+'</label>' for v in feeds["EXTRA"])
    interval = opts.get("update_interval_hours",24)
    feed_form = ('<h3>'+t("Rule sources","Zdroje pravidiel")+'</h3><label for="feed">'+t("Primary source","Hlavný zdroj")+'</label><select id="feed" name="feed" form="settings-form">'+primary+'</select><p>'+t("ET Pro requires a subscription key in the add-on configuration.","ET Pro vyžaduje predplatiteľský kľúč v konfigurácii doplnku.")+'</p>'+extras+'<label for="interval">'+t("Update interval (hours)","Interval aktualizácie (hodiny)")+'</label><input id="interval" type="number" min="6" max="24" name="interval" form="settings-form" value="'+e(interval)+'"><p>'+t("Changes apply at the next scheduled update.","Zmeny sa prejavia pri najbližšej plánovanej aktualizácii.")+'</p>')
    rows = [(t("Version","Verzia"), VERSION),
            (t("Live monitoring","Živé monitorovanie"), t("Process running — verify packets","Proces beží — overiť pakety") if capture["live_capture"] else t("Off / unavailable","Vypnuté / nedostupné")),
            (t("Active card","Aktívna karta"), capture.get("active_interface")),
            (t("Capture status","Stav zberu"), capture["capture_reason"]),
            (t("Selected card","Vybraná karta"), net["selected"]),
            (t("Packet statistics","Štatistiky paketov"), metrics["status"]),
            (t("Kernel packets (current run)","Pakety jadra (aktuálny beh)"), metrics.get("packets")),
            (t("Kernel drops","Stratené pakety"), metrics.get("drops")),
            (t("Drop ratio (%)","Strata paketov (%)"), metrics.get("drop_percent")),
            (t("Packets per second","Pakety za sekundu"), metrics.get("packets_per_second")),
            (t("Decoded traffic (Mbit/s)","Dekódovaná prevádzka (Mbit/s)"), metrics.get("decoded_mbps")),
            (t("Capture quality","Kvalita zberu"), t("Elevated packet loss","Zvýšená strata paketov") if (metrics.get("drop_percent") or 0) >= 1 else t("Below 1% loss","Strata pod 1 %") if metrics.get("drop_percent") is not None else None),
            (t("Last sample","Posledná vzorka"), metrics.get("timestamp")),
            (t("Rule diagnostics","Diagnostika pravidiel"), rules["rule_report_status"]),
            (t("Unique rules","Unikátne pravidlá"), rules["unique_rule_ids"]),
            (t("Total alerts","Incidenty celkom"), events.get("alerts_total")),
            (t("High severity","Vysoká závažnosť"), events.get("alerts_high")),
            (t("Medium severity","Stredná závažnosť"), events.get("alerts_medium")),
            (t("Low severity","Nízka závažnosť"), events.get("alerts_low")),
            (t("Last alert","Posledný incident"), events.get("last_alert")),
            (t("MQTT integration","Integrácia MQTT"), t("Optional","Voliteľná"))]
    rows = [(k, dates["day_time"](v,sk) if dates["moment"](v) else v) for k,v in rows]
    book = addresses["History"](ROOT)
    alerts_html = runpy.run_path(str(HERE / "alert-view-v017.py"))["render"](t,e,lambda v: format(v,",").replace(",","\u00a0"),ROOT,alert_params,alert_token,
        resolve=lambda addresses: names.lookup(ROOT,addresses), nameable=device_names["local_ip"], people=people,
        notify=bool(notifier["read"](ROOT).get("on")), saved=saved, test_form=network_scanner["test_form"])
    devices_html = network_scanner["render"](t,e,ROOT,device_params,scan_token,{**device_names["read"](ROOT),**device_names["read_devices"](ROOT)},
        scan_message or ("failed" if scanner.last=="failed" else ""),alert_token,scanner.running(),saved,followed=bool(book.data))
    save_button = '<button type="submit" form="settings-form">'+t("Save settings","Uložiť nastavenia")+'</button>'
    admin_only = '<p class="muted">'+t("Changes are available to administrators only.","Zmeny môže robiť iba správca.")+'</p>'
    settings_html = admin_only
    rules_html = '<p>'+t("Primary source","Hlavný zdroj")+': '+e(opts.get("rule_feed","et/open"))+'</p>'+admin_only
    if settings_token:
        rules_html = feed_form+save_button
        settings_html = ('<form id="settings-form" method="post" action="./">'
            '<input type="hidden" name="token" value="'+e(settings_token)+'"><label for="lang">'+t("Language","Jazyk")+'</label><select id="lang" name="language"><option value="auto"'+(" selected" if opts["language_preference"]=="auto" else "")+'>'+t("Automatic (browser)","Automaticky (prehliadač)")+'</option><option value="en"'+(" selected" if opts["language_preference"]=="en" else "")+'>English</option><option value="sk"'+(" selected" if opts["language_preference"]=="sk" else "")+'>Slovenčina</option></select>'
            '<label for="theme">'+t("Appearance","Vzhľad")+'</label><select id="theme" name="theme">'+ "".join('<option value="'+v+'"'+(" selected" if theme==v else "")+'>'+t(en,sk_label)+'</option>' for v,en,sk_label in (("auto","Automatic (browser)","Automaticky (prehliadač)"),("light","Light","Svetlý"),("dark","Dark","Tmavý")))+'</select>'
            '<label for="card">'+t("Network interface","Sieťová karta")+'</label><select id="card" name="interface">'+options+'</select><p>'+e(net["warning"] or (t("No physical cards visible in this container.","V kontajneri nie sú viditeľné fyzické karty.") if not net["interfaces"] else ""))+'</p>'
            +'<p>'+t("Enable live capture in the app configuration. Selecting a card does not enable capture.","Živý zber povoľ v konfigurácii aplikácie. Výber karty sám zber nezapína.")+'</p>'+save_button+'</form>')
    logo_lang = "sk" if sk else "en"
    logo_alt = t("HACZE SCUTELIS — Intelligent Network Defense — Your Network. Your Shield.",
                 "HACZE SCUTELIS — Inteligentná ochrana siete — Tvoja sieť. Tvoj štít.")

    def number(value):
        return "—" if type(value) is not int else format(value,",").replace(",","\u00a0")
    def large(value):
        if type(value) is not int or value < 1000000:
            return number(value)
        scale,unit=(10**9,t("bn","mld")) if value >= 10**9 else (10**6,t("M","mil."))
        text=format(value/scale,".2f")
        return (text.replace(".",",") if sk else text)+"\u00a0"+unit
    day = runpy.run_path(str(HERE / "alert-history-v014.py"))["overview"](ROOT,who=book.who)
    def card(value,label,chart="",kind=""):
        return '<div class="stat '+kind+'"><strong>'+e(value)+'</strong>'+e(label)+chart+'</div>'
    processed, dropped = events.get("packets_processed"), events.get("packets_dropped")
    loss = None
    if type(processed) is int and type(dropped) is int and processed > 0:
        loss = format(100*dropped/processed,".2f")+" %"
        loss = loss.replace(".",",") if sk else loss
    hourly = t("Alerts per hour, last 24 hours","Incidenty po hodinách za 24 hodín")
    cards = (card(number(events.get("alerts_total")),t("Total alerts","Incidenty celkom"),bars(day["hours"],hourly) if day else "")
        +'<a href="./?av=high&amp;ap=all#history" style="text-decoration:none;color:inherit;display:grid">'+card(number(events.get("alerts_high")),t("High severity","Vysoká závažnosť"),bars(day["high"],hourly) if day else "","high")+'</a>'
        +card(large(processed),t("Processed packets","Spracované pakety"))
        +card(loss,t("Lost packets","Stratené pakety")))
    used, limit = log_usage(ROOT)
    gib = lambda size: format(size/1024**3,".1f").replace(".","," if sk else ".")
    general = [(t("Unique rules","Unikátne pravidlá"),number(rules["unique_rule_ids"])),
        (t("Rule source","Zdroj pravidiel"),opts.get("rule_feed","et/open")),
        (t("Last rule update","Posledná aktualizácia pravidiel"),dates["day_time"](status.get("last_rule_update"),sk)),
        (t("Logs","Logy"),gib(used)+" / "+gib(limit)+" GiB")]
    general_html = "".join("<tr><th>"+e(k)+"</th><td>"+e(v)+"</td></tr>" for k,v in general)
    general_html = '<table>'+general_html+'</table><progress max="'+str(limit)+'" value="'+str(min(used,limit))+'"></progress>'
    if day is None:
        sources_html = '<p>'+t("History unavailable","História nedostupná")+'</p>'
    elif not day["sources"]:
        sources_html = '<p>'+t("No alerts in the last 24 hours, apart from technical ones","Za 24 hodín žiadne incidenty okrem technických")+'</p>'
    else:
        known, others = names.lookup(ROOT,[ip for (ip,_),_ in day["sources"]]), people()
        def source(ip,who):
            if not ip:
                return "—"
            name = None if who==addresses["UNKNOWN"] else (known.get(ip) if who is None or who==book.current(ip) else None) or others.get(who)
            text = name+" ("+ip+")" if name else ip
            return '<a href="'+e("./?"+urlencode({"av":"all","ap":"24h","aq":alert_view["subject_of"](ip,who)})+"#history")+'">'+e(text)+'</a>'
        sources_html = '<table><tr><th>'+t("Source device","Zdrojové zariadenie")+'</th><th>'+t("Alerts","Incidenty")+'</th></tr>'+"".join(
            '<tr><td>'+source(*end)+'</td><td>'+number(count)+'</td></tr>' for end,count in day["sources"])+'</table><p class="muted">'+t("Without technical alerts.","Bez technických incidentov.")+'</p>'
        if day["truncated"]:
            sources_html += '<p class="muted">'+t("Counted from the newest 50,000 alerts.","Počítané z najnovších 50 000 incidentov.")+'</p>'
    state = t("Capture running","Zber beží")+" · "+str(capture.get("active_interface") or "—") if capture["live_capture"] else t("Capture off or unavailable","Zber vypnutý alebo nedostupný")
    table = "".join("<tr><th>"+e(k)+"</th><td>"+e(v)+"</td></tr>" for k,v in rows)

    contacts = "".join('<p><small>'+e(t(en,sk_label))+'</small><a href="'+href+'" target="_blank" rel="noopener noreferrer">'+address+'</a></p>' for en,sk_label,address,href in CONTACTS)
    contact = ('<button type="button" class="contact" popovertarget="contact-card" title="'+t("Contact","Kontakt")+'"><span class="name"><b>SCUTELIS</b><small>HACZE · '+t("Your Network. Your Shield.","Tvoja sieť. Tvoj štít.")+'</small></span>'+SHIELD+'</button>'
        f'<div class="card" id="contact-card" popover><picture><source type="image/svg+xml" srcset="./logo-{logo_lang}.svg">'
        f'<img src="./logo-{logo_lang}.png" width="1600" height="960" loading="lazy" alt="{e(logo_alt)}"></picture>'
        '<b>HACZE SCUTELIS</b><div>'+t("Security for your network","Bezpečnosť tvojej siete")+'</div><div class="muted">'+t("Runs as a Home Assistant app","Beží ako doplnok Home Assistanta")+'</div><p><small>'+t("Version","Verzia")+'</small>'+e(VERSION)+'</p>'+contacts+'</div>')
    nav = "".join('<a href="#'+anchor+'">'+t(en,sk_label)+'</a>' for anchor,en,sk_label in
        (("overview","Overview","Prehľad"),("devices","Devices","Zariadenia"),("history","Alerts","Incidenty"),("rules","Rules","Pravidlá"),("ips","IPS","IPS"),("settings","Settings","Nastavenia")))
    setup_html = seen_html = ""
    if opts.get("mode","ids")=="ids":
        found = guide["cards"](net["interfaces"],preferred=network_scanner["default_route"]()[0])
        live = opts.get("live_capture") is True
        done = guide["steps"](ROOT,found,sel.read(),live,capture)
        if not all(done):
            reason = capture["capture_reason"] if capture["capture_reason"] in guide["REASONS"] else net["reason"]
            setup_html = guide["render"](t,e,done,found,sel.read(),live,reason,settings_token)
        if capture["live_capture"]:
            present = [d for d in network_scanner["load"](ROOT)["devices"].values() if d.get("online") and d.get("kind")!="self"]
            sight = visibility["read"](ROOT,[d["ip"] for d in present],router=next((d["ip"] for d in present if d.get("kind")=="router"),None))
            called = {d["ip"]:d.get("name") or d.get("host") or d.get("maker") for d in present}
            called.update(names.lookup(ROOT,sight["silent"][:60]))
            seen_html = visibility["render"](t,e,sight,called,listener.active)
    overview_html = ('<div class="tab" id="overview"><h2>'+t("Overview","Prehľad")+'</h2><p><span class="pill'+("" if capture["live_capture"] else " off")+'">'+e(state)+'</span> <span class="muted">'+t("Last alert","Posledný incident")+': '+e(dates["day_time"](events.get("last_alert"),sk))+'</span></p>'+setup_html+
        '<div class="grid">'+cards+'</div><div class="grid wide"><section class="box"><h3>'+t("General statistics","Všeobecné štatistiky")+'</h3>'+general_html+'</section>'
        '<section class="box"><h3>'+t("Top sources, last 24 hours","Najčastejšie zdroje za 24 hodín")+'</h3>'+sources_html+'</section></div>'+seen_html+
        '<section class="box"><details id="status"><summary>'+t("Detailed status","Podrobný stav")+'</summary><table>'+table+'</table></details></section></div>')
    return ('<!doctype html><html data-theme="'+theme+'" lang="'+opts["language"]+'"><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">'
            ''+('<meta http-equiv="refresh" content="2;url=./?dv=all&amp;dr='+str(time.monotonic_ns())+'#devices">' if scanner.running() else '')+'<title>HACZE SCUTELIS</title><link rel="icon" href="./favicon.ico" type="image/x-icon"><style>'+STYLE+'</style>'
            '<body><header><nav>'+nav+'</nav>'+contact+'</header><main>'+overview_html
            +'<div class="tab" id="devices"><section class="box"><h2>'+t("Devices","Zariadenia")+'</h2>'+devices_html+'</section></div>'
            +'<div class="tab" id="history"><section class="box"><h2>'+t("Alerts","Incidenty")+'</h2>'+alerts_html+'</section></div>'
            +'<div class="tab" id="rules"><section class="box"><h2>'+t("Rules","Pravidlá")+'</h2>'+rules_html+'</section></div>'
            +'<div class="tab" id="ips"><section class="box scroll"><h2>'+t("IPS control","Ovládanie IPS")+'</h2><p>'+t("Inline activation requires verified interfaces, administrator authorization and explicit confirmation.","Aktivácia inline IPS vyžaduje overené rozhrania, oprávnenie administrátora a výslovné potvrdenie.")+'</p>'+ips_html+'</section><section class="box scroll" id="ips-history"><h2>'+t("IPS history","História IPS")+'</h2>'+ips_history_html+'</section></div>'
            +'<div class="tab" id="settings"><section class="box"><h2>'+t("Settings","Nastavenia")+'</h2>'+settings_html+'</section></div></main><script>'+OPEN_SCRIPT+'</script></body></html>')

class Handler(BaseHTTPRequestHandler):
    # Authorization remains closed unless the reviewed Supervisor is verified.
    ips_preview_key = secrets.token_bytes(32)
    ips_control = None
    ips_trusted_supervisor = False
    def admin_context(self, scope):
        if self.ips_trusted_supervisor is not True:
            return None, ""
        identity = principal(self.client_address[0], self.headers,
                             trusted_supervisor=self.ips_trusted_supervisor)
        if not identity or identity.get("verified") is not True or identity.get("admin") is not True:
            return None, ""
        message = (scope + ":" + identity["id"]).encode()
        return identity, hmac.new(CSRF_KEY, message, "sha256").hexdigest()

    def ips_context(self):
        if self.ips_control is None:
            return None, ""
        return self.admin_context("ips")

    def ips_controls(self, rule_query=""):
        identity, token = self.ips_context()
        if not identity:
            return ""
        status = self.ips_control.status()
        panel=runpy.run_path("/opt/hacze_scutelis/ips/ips-controls-panel.py")
        result=panel["render"](status, identity, token, enabled=status.get("controls_enabled") is True,
            deactivate_available=status.get("deactivation_available") is True)
        if status["process"]["state"]=="running" and isinstance(status.get("approved_rules"),dict):
            try:
                source=ROOT/"ips-runtime/source.rules"
                if source.stat().st_size>128*1024**2:
                    raise ValueError("Rule snapshot too large")
                catalog=runpy.run_path("/opt/hacze_scutelis/ips/ips-rule-policy.py")["catalog"]
                result+=panel["render_catalog"](catalog(source.read_text(),rule_query),status["approved_rules"],token,rule_query,revision=status["policy_revision"])
            except (OSError,ValueError,TypeError):
                result+="<p>Rule catalog unavailable / Katalóg pravidiel nedostupný</p>"
        result+=diagnostics(ROOT,status)
        result+=panel["render_scoped"](status,token)
        try:
            snapshot=ROOT/"ips-runtime/source.rules"
            if snapshot.is_symlink() or (snapshot.exists() and snapshot.stat().st_size>128*1024**2):
                raise ValueError("Unsafe rule snapshot")
            source_text=snapshot.read_text() if snapshot.is_file() else ""
            policy=runpy.run_path("/opt/hacze_scutelis/ips/ips-rule-policy.py")
            try:
                saved=policy["load_approval_draft"](ROOT/"status/ips-approvals.json",source_text)
                result+=panel["render_saved_approvals"](saved, status.get("approved_rules") if status.get("controls_enabled") is True and not status.get("recovery_required") else None, token, status.get("policy_revision"))
            except (OSError,ValueError,TypeError):
                result+="<p>Uložené schválenia nedostupné</p>"
            rows=policy["load_reviewed_exceptions"](ROOT/"status/ips-exceptions.json",source_text)
            result+=panel["render_exception_drafts"](rows)
            if status.get("controls_enabled") is True:
                result+=panel["render_exception_forms"](rows,token)
        except (OSError,ValueError,TypeError):
            result+="<p>Výnimky nedostupné / Exception drafts unavailable</p>"
        return result+audit_view(ROOT)
    def exception_draft_post(self):
        identity, token = self.ips_context()
        if not identity or self.ips_control.status().get("controls_enabled") is not True:
            return self.send(403,"Forbidden")
        action="exception_draft"
        code=400
        try:
            if len(self.headers.get_all("Content-Type",[]))!=1 or self.headers.get_content_type()!="application/x-www-form-urlencoded":
                return self.send(415,"Unsupported content type")
            lengths=self.headers.get_all("Content-Length",[])
            if len(lengths)!=1 or self.headers.get("Transfer-Encoding") is not None or not lengths[0].isascii() or not lengths[0].isdigit():
                raise ValueError("Invalid length")
            size=int(lengths[0])
            if not 0<size<=4096:
                raise ValueError("Invalid length")
            body=self.rfile.read(size)
            if len(body)!=size:
                raise ValueError("Incomplete body")
            form=parse_qs(body.decode("utf-8"),keep_blank_values=True,strict_parsing=True,max_num_fields=7)
            if set(form)!={"csrf","action","kind","ip","sid","reason","confirm"} or any(len(v)!=1 for v in form.values()):
                raise ValueError("Invalid fields")
            fields={k:v[0] for k,v in form.items()}
            if not secrets.compare_digest(fields["csrf"].encode(),token.encode()):
                return self.send(403,"Forbidden")
            if fields["action"] not in ("add","remove") or fields["confirm"]!="draft":
                raise ValueError("Confirmation required")
            action="exception_draft_"+fields["action"]
            if fields["kind"] not in ("rule_ip","bypass_ip"):
                raise ValueError("Invalid kind")
            raw_sid=fields["sid"]
            if fields["kind"]=="rule_ip":
                if not raw_sid.isascii() or not raw_sid.isdigit() or len(raw_sid)>10 or not 1<=int(raw_sid)<=4294967295:
                    raise ValueError("Invalid SID")
                sid=int(raw_sid)
            else:
                if raw_sid:
                    raise ValueError("Unexpected SID")
                sid=None
            import shutil
            if shutil.disk_usage(ROOT).free<5*1024**3:
                raise OSError("Storage limit")
            snapshot=ROOT/"ips-runtime/source.rules"
            if snapshot.is_symlink() or (snapshot.exists() and snapshot.stat().st_size>128*1024**2):
                raise ValueError("Unsafe snapshot")
            source=snapshot.read_text() if snapshot.is_file() else ""
            policy=runpy.run_path("/opt/hacze_scutelis/ips/ips-rule-policy.py")
            path=ROOT/"status/ips-exceptions.json"
            if fields["action"]=="add":
                policy["add_saved_exception"](path,source,{"kind":fields["kind"],"ip":fields["ip"],"sid":sid,"reason":fields["reason"]})
            else:
                policy["remove_saved_exception"](path,source,fields["kind"],fields["ip"],sid)
            code=204
        except (ValueError,TypeError):
            code=400
        except OSError:
            code=503
        if not audit_ips(ROOT,identity["id"],action,code):
            print("IPS exception draft audit unavailable",flush=True)
        if code!=204:
            return self.send(code,"Exception draft rejected")
        self.send_response(303)
        self.send_header("Location","../#ips-exceptions")
        self.send_header("Cache-Control","no-store")
        self.send_header("Content-Length","0")
        self.end_headers()

    def ips_post(self, approvals=False, preview=False, scoped=False, host=False):
        identity, token = self.ips_context()
        if not identity:
            return self.send(403,"Forbidden")
        try:
            lengths=self.headers.get_all("Content-Length",[])
            if len(lengths)!=1 or self.headers.get("Transfer-Encoding") is not None:
                raise ValueError()
            if not lengths[0].isascii() or not lengths[0].isdigit():
                raise ValueError()
            size=int(lengths[0])
            if not 0<size<=(16384 if approvals or preview else 1024):
                raise ValueError()
            body=self.rfile.read(size)
            if len(body)!=size:
                raise ValueError()
        except (ValueError,OSError):
            return self.send(400,"Invalid request")
        adapter=runpy.run_path("/opt/hacze_scutelis/ips/ips-http-adapter.py")
        if scoped:
            if len(self.headers.get_all("Content-Type",[]))!=1 or self.headers.get_content_type()!="application/x-www-form-urlencoded":
                return self.send(415,"Unsupported content type")
            before=self.ips_control.status()
            try:
                fields=parse_qs(body.decode(),strict_parsing=True,keep_blank_values=True,max_num_fields=4,errors="strict")
                required={"csrf","revision"} if preview else {"csrf","revision","seal","confirm"}
                if set(fields)!=required or any(len(v)!=1 for v in fields.values()):
                    raise ValueError()
                if not token or not secrets.compare_digest(fields["csrf"][0].encode(),token.encode()):
                    raise PermissionError()
                revision=fields["revision"][0]
                if len(revision)!=32 or any(c not in "0123456789abcdef" for c in revision):
                    raise ValueError()
                args=dict(source=ROOT/"ips-runtime/source.rules",saved=ROOT/"status/ips-exceptions.json",revision=revision,host=host)
                if preview:
                    current,desired=adapter["scoped_preview"](self.ips_control,**args)
                    seal=adapter["scoped_seal"](self.ips_preview_key,token,revision,desired,host)
                    panel=runpy.run_path("/opt/hacze_scutelis/ips/ips-controls-panel.py")
                    if host:
                        status=self.ips_control.status()
                        if status["policy_revision"]!=revision:
                            raise RuntimeError()
                        content=panel["render_host_preview"](current,desired,token,revision,seal,status["approved_rules"])
                    else:
                        content=panel["render_scoped_preview"](current,desired,token,revision,seal)
                    return self.send(200,"<!doctype html><meta charset=utf-8>"+content)
                if fields["confirm"]!=["apply-host" if host else "apply-scoped"]:
                    raise ValueError()
                adapter["scoped_confirm"](self.ips_control,**args,csrf=token,seal=fields["seal"][0],key=self.ips_preview_key)
                code=204
            except PermissionError:
                code=403
            except (ValueError,TypeError):
                code=400
            except RuntimeError:
                code=409
            except (OSError,subprocess.SubprocessError):
                code=503
            if preview:
                return self.send(code,"Náhľad nie je dostupný. Skontrolujte schválenia SID a obnovte stránku.")
            return self.ips_result(identity,"apply_host" if host else "apply_scoped",code,before,"../#ips-exceptions")
        if preview:
            try:
                current,desired,revision=adapter["preview"](self.ips_control,peer=self.client_address[0],
                    headers=self.headers,body=body,expected_csrf=token,trusted_supervisor=True,
                    source=ROOT/"ips-runtime/source.rules")
                seal=adapter["policy_seal"](self.ips_preview_key,token,revision,desired)
                panel=runpy.run_path("/opt/hacze_scutelis/ips/ips-controls-panel.py")
                return self.send(200,"<!doctype html><html><meta charset='utf-8'><body>"+panel["render_preview"](current,desired,token,revision,seal)+"</body></html>")
            except PermissionError:
                return self.send(403,"Forbidden")
            except (ValueError,UnicodeError):
                return self.send(400,"Invalid preview")
            except RuntimeError:
                return self.send(409,"Policy changed; reload and review again")
            except OSError:
                return self.send(503,"Rule snapshot unavailable")
        before=self.ips_control.status()
        code=adapter["handle_approvals" if approvals else "handle"](
            self.ips_control, method="POST", peer=self.client_address[0],
            headers=self.headers, body=body, expected_csrf=token, trusted_supervisor=True,
            **({"require_revision":True,"require_seal":True,"seal_key":self.ips_preview_key} if approvals else {}))
        action="apply_policy" if approvals else "control"
        if not approvals:
            try:
                value=parse_qs(body.decode("utf-8"),max_num_fields=3).get("action",[""])[0]
                if value in ("start","stop","deactivate","acknowledge"):
                    action=value
            except (ValueError,UnicodeError):
                pass
        return self.ips_result(identity,action,code,before,"../#ips")

    def ips_result(self,identity,action,code,before,location):
        after=self.ips_control.status()
        if not audit_ips(ROOT,identity["id"],action,code,before,after):
            print("IPS audit unavailable",flush=True)
        if code==204:
            self.send_response(303)
            self.send_header("Location",location)
            self.send_header("Cache-Control","no-store")
            self.send_header("Content-Length","0")
            self.end_headers()
        else:
            self.send(code,"IPS action rejected")

    def setup(self):
        super().setup()
        self.connection.settimeout(10)
    def allowed(self):
        return self.client_address[0] == "172.30.32.2"
    def send(self, code, body, *, dashboard=False):
        if not dashboard:  # the dashboard is translated where it is built
            try:
                body = localize(body, settings(self.headers.get("Accept-Language",""))[0]["language"] == "sk")
            except (OSError, ValueError, KeyError, TypeError, AttributeError):
                pass
        raw = body.encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type","text/html; charset=utf-8")
        self.send_header("Cache-Control","no-store")
        self.send_header("X-Content-Type-Options","nosniff")
        policy="default-src 'none'; style-src 'unsafe-inline'; form-action 'self'; base-uri 'none'"
        if dashboard:
            policy+="; img-src 'self'; script-src '"+OPEN_SCRIPT_HASH+"'"
        self.send_header("Content-Security-Policy",policy)
        self.send_header("Content-Length",str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)
    def parse_request(self):
        if not super().parse_request():
            return False
        if not self.allowed():
            self.send(403,"Forbidden")
            self.close_connection=True
            return False
        return True
    def alerts_post(self, rename=False):
        identity, expected_token = self.admin_context("alerts")
        if not identity:
            return self.send(403,"Forbidden")
        try:
            if len(self.headers.get_all("Content-Type",[]))!=1 or self.headers.get_content_type() != "application/x-www-form-urlencoded":
                return self.send(415,"Unsupported content type")
            lengths=self.headers.get_all("Content-Length",[])
            if len(lengths)!=1 or self.headers.get("Transfer-Encoding") is not None or not lengths[0].isascii() or not lengths[0].isdigit():
                return self.send(400,"Invalid request")
            n=int(lengths[0])
            if not 0 < n <= 16384:
                return self.send(400,"Invalid request")
            body=self.rfile.read(n)
            if len(body)!=n:
                return self.send(400,"Invalid request")
            form=parse_qs(body.decode("utf-8"),max_num_fields=120,keep_blank_values=True,strict_parsing=True,errors="strict")
            if set(form)-({"alert_token","av","ap","aq","ip","label","back"} if rename else {"alert_token","av","ap","aq","hide","show","confirm"}) or any(len(v)!=1 for k,v in form.items() if k!="confirm"):
                return self.send(400,"Invalid fields")
            if not secrets.compare_digest(form.get("alert_token",[""])[0].encode(),expected_token.encode()):
                return self.send(403,"Forbidden")
            if rename:
                params=alert_view["parse_params"]({k:form[k] for k in ("av","ap","aq") if k in form})
                device_names["save"](ROOT,form.get("ip",[""])[0],form.get("label",[""])[0])
                if form.get("back")==["devices"]:
                    self.send_response(303)
                    self.send_header("Location","./?dv=all&ok=2&dr="+str(time.monotonic_ns())+"#devices")
                    self.end_headers()
                    return
                return self.back_to_alerts(params)
            actions=[k for k in ("hide","show") if k in form]
            if len(actions)!=1:
                return self.send(400,"Invalid action")
            params=alert_view["parse_params"]({k:form[k] for k in ("av","ap","aq") if k in form})
            key=form[actions[0]][0]
            sid,separator,source=key.partition("|")
            if not separator or not sid.isascii() or not sid.isdigit():
                return self.send(400,"Invalid rule")
            sid,source=int(sid),source or None
            if actions[0]=="hide":
                severity=alert_view["severity_of"](ROOT,sid)
                if severity is None:
                    return self.send(400,"Unknown rule")
                if severity==1 and (source is None or key not in form.get("confirm",[])):
                    return self.send(400,"Tick the confirmation first / Najprv zaškrtni potvrdenie")
            alert_view["change_hidden"](ROOT,actions[0],sid,source)
            self.back_to_alerts(params)
        except (ValueError, OSError, UnicodeError):
            self.send(400,"Unable to save")
    def scan_post(self):
        identity, expected_token = self.admin_context("scan")
        if not identity:
            return self.send(403,"Forbidden")
        try:
            if len(self.headers.get_all("Content-Type",[]))!=1 or self.headers.get_content_type() != "application/x-www-form-urlencoded":
                return self.send(415,"Unsupported content type")
            lengths=self.headers.get_all("Content-Length",[])
            if len(lengths)!=1 or self.headers.get("Transfer-Encoding") is not None or not lengths[0].isascii() or not lengths[0].isdigit():
                return self.send(400,"Invalid request")
            n=int(lengths[0])
            if not 0 < n <= 512:
                return self.send(400,"Invalid request")
            fields={"scan_token","every"} if self.path=="/scan-every" else {"scan_token"}
            form=parse_qs(self.rfile.read(n).decode("utf-8"),max_num_fields=len(fields),strict_parsing=True,errors="strict")
            if set(form)!=fields or any(len(v)!=1 for v in form.values()):
                return self.send(400,"Invalid fields")
            if not secrets.compare_digest(form["scan_token"][0].encode(),expected_token.encode()):
                return self.send(403,"Forbidden")
            if self.path=="/scan-every":
                if form["every"][0] not in ("0","1","6","24"):
                    return self.send(400,"Invalid interval")
                network_scanner["set_schedule"](ROOT,int(form["every"][0]),settings(self.headers.get("Accept-Language",""))[0]["language"])
                return self.redirect("./?dv=all&ok=1&dr="+str(time.monotonic_ns())+"#devices")
            if scanner.running() or scanner.start(ROOT)=="started":
                self.send_response(303)
                self.send_header("Location","./?dv=all#devices")
                self.end_headers()
                return
            _, alert_token = self.admin_context("alerts")
            _, settings_token = self.admin_context("settings")
            self.send(200,page(self.headers.get("Accept-Language",""),"",self.ips_controls(),settings_token=settings_token,
                alert_token=alert_token,scan_token=expected_token,scan_message="busy"),dashboard=True)
        except (ValueError, OSError, UnicodeError):
            self.send(400,"Unable to scan")
    def small_form(self, scope, token_field, fields):
        """One value per field from an administrator's form, or None after an error was sent."""
        identity, expected_token = self.admin_context(scope)
        if not identity:
            self.send(403,"Forbidden")
            return None
        lengths=self.headers.get_all("Content-Length",[])
        if len(self.headers.get_all("Content-Type",[]))!=1 or self.headers.get_content_type() != "application/x-www-form-urlencoded":
            self.send(415,"Unsupported content type")
            return None
        if len(lengths)!=1 or self.headers.get("Transfer-Encoding") is not None or not lengths[0].isascii() or not lengths[0].isdigit() or not 0 < int(lengths[0]) <= 512:
            self.send(400,"Invalid request")
            return None
        try:
            form=parse_qs(self.rfile.read(int(lengths[0])).decode("utf-8"),max_num_fields=len(fields)+1,strict_parsing=True,errors="strict")
        except (ValueError,UnicodeError):
            self.send(400,"Invalid request")
            return None
        if set(form)!=set(fields)|{token_field} or any(len(v)!=1 for v in form.values()):
            self.send(400,"Invalid fields")
            return None
        if not secrets.compare_digest(form[token_field][0].encode(),expected_token.encode()):
            self.send(403,"Forbidden")
            return None
        return {k:v[0] for k,v in form.items()}

    def redirect(self, location):
        self.send_response(303)
        self.send_header("Location",location)
        self.end_headers()

    def device_post(self):
        form=self.small_form("scan","scan_token",("mac","action"))
        if form is None:
            return
        mac, action = form["mac"], form["action"]
        try:
            if action=="probe":
                network_scanner["probe"](ROOT,mac)
                return self.redirect("./?"+urlencode({"dv":"all","dp":mac,"dr":time.monotonic_ns()})+"#devices")
            if action in ("know","suspect","forget"):
                network_scanner["decide"](ROOT,mac,action)
                threading.Thread(target=scanner.settle,args=(ROOT,),daemon=True).start()
                return self.redirect("./?"+urlencode({"dv":"all","do":mac,"ok":"2","dr":time.monotonic_ns()})+"#devices")
            self.send(400,"Invalid action")
        except (ValueError,OSError):
            self.send(400,"Unable to save")

    def notify_test_post(self):
        form=self.small_form("alerts","alert_token",("back",))
        if form is None:
            return
        if form["back"] not in ("devices","history"):
            return self.send(400,"Invalid value")
        sk=settings(self.headers.get("Accept-Language",""))[0]["language"]=="sk"
        text=("Toto je skúška. Takto ťa upozorním na nové zariadenie alebo závažný incident." if sk
              else "This is a test. A new device or a high severity alert will look like this.")
        url=app_link("/test")
        if url:
            text+="\n\n[**"+("Klikni sem a over, že sa SCUTELIS otvorí" if sk else "Select this to check that SCUTELIS opens")+"**]("+url+")"
        sent=core_post("services/persistent_notification/create",{"title":"HACZE SCUTELIS","message":text,"notification_id":"hacze_scutelis_test"})
        self.redirect("./?"+urlencode({("dv" if form["back"]=="devices" else "av"):"all" if form["back"]=="devices" else "important",
            "ok":"3" if sent else "4"})+"#"+form["back"])

    def setup_post(self):
        form=self.small_form("settings","token",("interface",))
        if form is None:
            return
        try:
            opts, sel = settings()
            cards = preflight["check"](opts)["interfaces"]
            if form["interface"] not in cards or not sel.save(form["interface"],cards):
                return self.send(400,"Invalid interface")
        except (ValueError,OSError):
            return self.send(400,"Unable to save")
        self.redirect("./#overview")

    def notify_post(self):
        form=self.small_form("alerts","alert_token",("on",))
        if form is None:
            return
        if form["on"] not in ("0","1"):
            return self.send(400,"Invalid value")
        try:
            notifier["enable"](ROOT,form["on"]=="1",settings(self.headers.get("Accept-Language",""))[0]["language"])
        except OSError:
            return self.send(400,"Unable to save")
        self.redirect("./?av=important&ok=1#history")

    def back_to_alerts(self, params):
        self.send_response(303)
        self.send_header("Location","./?"+urlencode({k:v for k,v in zip(("av","aq","ap"),params) if v}|{"ok":"2"})+"#history")
        self.end_headers()
    def do_GET(self):
        if not self.allowed():
            return self.send(403,"Forbidden")
        if len(self.path)>2048:
            return self.send(400,"Invalid request")
        try:
            if self.path in BRAND_FILES:
                raw=(HERE/self.path[1:]).read_bytes()
                self.send_response(200)
                self.send_header("Content-Type",BRAND_FILES[self.path])
                self.send_header("Content-Length",str(len(raw)))
                self.send_header("X-Content-Type-Options","nosniff")
                self.send_header("Content-Security-Policy","default-src 'none'; style-src 'unsafe-inline'")
                self.send_header("Cache-Control","private, no-cache")
                self.end_headers()
                self.wfile.write(raw)
                return
            target=urlsplit(self.path)
            if target.path!="/" or target.netloc or target.scheme:
                return self.send(404,"Not found")
            query=parse_qs(target.query,keep_blank_values=True,max_num_fields=6)
            saved={"1":True,"2":"changed","3":"tested","4":"untested","5":"arrived"}.get((query.pop("ok",None) or [""])[0],False)  # set by the redirect after saving
            _, settings_token = self.admin_context("settings")
            _, alert_token = self.admin_context("alerts")
            _, scan_token = self.admin_context("scan")
            if {"dv","dq","dp","do"} & set(query):
                try:
                    params=network_scanner["parse_params"](query)
                except ValueError:
                    return self.send(400,"Invalid filters")
                self.send(200,page(self.headers.get("Accept-Language",""),"",self.ips_controls(),settings_token=settings_token,alert_token=alert_token,device_params=params,scan_token=scan_token,saved=saved),dashboard=True)
            elif {"av","ap","aq","ao"} & set(query):
                try:
                    params=alert_view["parse_params"](query)
                except ValueError:
                    return self.send(400,"Invalid filters")
                self.send(200,page(self.headers.get("Accept-Language",""),"",self.ips_controls(),settings_token=settings_token,alert_params=params,alert_token=alert_token,scan_token=scan_token,saved=saved),dashboard=True)
            elif "rule_search" in query:
                if set(query)!={"rule_search"} or len(query["rule_search"])!=1 or len(query["rule_search"][0])>128:
                    return self.send(400,"Invalid search")
                self.send(200,page(self.headers.get("Accept-Language",""),"",self.ips_controls(query["rule_search"][0]),settings_token=settings_token,alert_token=alert_token,scan_token=scan_token),dashboard=True)
            else:
                self.send(200,page(self.headers.get("Accept-Language",""),target.query,self.ips_controls(),settings_token=settings_token,alert_token=alert_token,scan_token=scan_token),dashboard=True)
        except (OSError, ValueError, TypeError, KeyError):
            self.send(503,"Configuration unavailable / Konfigurácia nedostupná")
    def do_POST(self):
        if not self.allowed():
            return self.send(403,"Forbidden")
        if self.path in ("/ips/host-preview","/ips/host-confirm"):
            return self.ips_post(scoped=True,host=True,preview=self.path=="/ips/host-preview")
        if self.path in ("/ips/scoped-preview","/ips/scoped-confirm"):
            return self.ips_post(scoped=True,preview=self.path=="/ips/scoped-preview")
        if self.path == "/ips/exception-drafts":
            return self.exception_draft_post()
        if self.path == "/ips/action":
            return self.ips_post()
        if self.path == "/ips/preview":
            return self.ips_post(preview=True)
        if self.path == "/ips/approvals":
            return self.ips_post(approvals=True)
        if self.path == "/device":
            return self.device_post()
        if self.path == "/notify-test":
            return self.notify_test_post()
        if self.path == "/alert-notify":
            return self.notify_post()
        if self.path == "/setup":
            return self.setup_post()
        if self.path in ("/scan","/scan-every"):
            return self.scan_post()
        if self.path in ("/alerts","/names"):
            return self.alerts_post(rename=self.path=="/names")
        if self.path != "/":
            return self.send(404,"Not found")
        identity, expected_token = self.admin_context("settings")
        if not identity:
            return self.send(403,"Forbidden")
        try:
            if len(self.headers.get_all("Content-Type",[]))!=1 or self.headers.get_content_type() != "application/x-www-form-urlencoded":
                return self.send(415,"Unsupported content type")
            lengths=self.headers.get_all("Content-Length",[])
            if len(lengths)!=1 or self.headers.get("Transfer-Encoding") is not None or not lengths[0].isascii() or not lengths[0].isdigit():
                return self.send(400,"Invalid request")
            n = int(lengths[0])
            if not 0 < n <= 2048:
                return self.send(400,"Invalid request")
            body=self.rfile.read(n)
            if len(body)!=n:
                return self.send(400,"Invalid request")
            form = parse_qs(body.decode("utf-8"), max_num_fields=12, keep_blank_values=True, strict_parsing=True, errors="strict")
            if set(form) - {"token","language","interface","feed","extra","interval","theme"} or any(len(v)!=1 for k,v in form.items() if k!="extra"):
                return self.send(400,"Invalid fields")
            if not secrets.compare_digest(form.get("token",[""])[0].encode(),expected_token.encode()):
                return self.send(403,"Forbidden")
            opts, sel = settings()
            lang = form.get("language",[""])[0]
            card = form.get("interface",[""])[0]
            theme = form.get("theme",[Selection(ROOT / "status/theme","auto").read()])[0]
            if theme not in ("auto","light","dark"):
                return self.send(400,"Invalid theme")
            cards = preflight["check"](opts)["interfaces"]
            if lang not in ("auto","en","sk") or (card not in sel.choices(cards) and card != sel.read()):
                return self.send(400,"Invalid selection")
            values = {"rule_feed": form.get("feed",[""])[0], "additional_sources": form.get("extra",[]), "update_interval_hours": int(form.get("interval",[""])[0])}
            validate_feeds(dict(opts, **values))
            feeds["save"](ROOT / "options.json", values, validate_feeds)
            if card != sel.read() and not sel.save(card,cards):
                return self.send(400,"Invalid interface")
            Selection(ROOT / "status/language","auto").save(lang,["en","sk"])
            Selection(ROOT / "status/theme","auto").save(theme,["light","dark"])
            self.send_response(303)
            self.send_header("Location","./")
            self.end_headers()
        except (ValueError, OSError, UnicodeError):
            self.send(400,"Unable to save")
    def log_message(self, format, *args):
        pass

class SupervisorHTTP(http.client.HTTPConnection):
    def connect(self):
        self.sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.sock.settimeout(self.timeout)
        self.sock.connect("/run/supervisor/api/supervisor.sock")

def self_slug(connection_factory=SupervisorHTTP):
    """This app's own slug, or None; without it notifications simply have no links."""
    connection=connection_factory("supervisor", timeout=10)
    try:
        connection.request("GET","/addons/self/info",headers={"Authorization":"Bearer "+os.environ["SUPERVISOR_TOKEN"]})
        response=connection.getresponse()
        slug=json.load(response)["data"]["slug"] if response.status==200 else None
        return slug if isinstance(slug,str) and re.fullmatch(r"[a-z0-9_-]{1,100}",slug) else None
    except (OSError,ValueError,TypeError,KeyError,http.client.HTTPException):
        return None
    finally:
        connection.close()

def ingress_port():
    connection = SupervisorHTTP("supervisor", timeout=10)
    try:
        connection.request("GET", "/addons/self/info", headers={"Authorization": "Bearer " + os.environ["SUPERVISOR_TOKEN"]})
        response = connection.getresponse()
        if response.status != 200:
            raise RuntimeError("Supervisor ingress API unavailable")
        port = json.load(response)["data"]["ingress_port"]
        if type(port) is not int or not 62000 <= port <= 65500:
            raise ValueError("Invalid dynamic ingress port")
        return port
    finally:
        connection.close()

# Minimum stable Supervisor release supporting the reviewed identity contract.
def supported_supervisor_version(value):
    import re
    if not isinstance(value,str) or not re.fullmatch(r"[0-9]{4}\.[0-9]{1,2}\.[0-9]{1,4}",value):
        return False
    year,month,patch=map(int,value.split("."))
    return 1<=month<=12 and (year,month,patch)>=(2026,12,2)

def verified_supervisor(connection_factory=SupervisorHTTP):
    connection=None
    try:
        connection=connection_factory("supervisor",timeout=10)
        connection.request("GET","/supervisor/info",headers={"Authorization":"Bearer "+os.environ["SUPERVISOR_TOKEN"]})
        response=connection.getresponse()
        return response.status==200 and supported_supervisor_version(json.load(response)["data"]["version"])
    except (OSError,ValueError,TypeError,KeyError,http.client.HTTPException,AttributeError):
        return False
    finally:
        if connection is not None:
            connection.close()

if __name__ == "__main__":
    port = ingress_port()
    APP["slug"] = self_slug()
    trusted=verified_supervisor()
    Handler.ips_control = runpy.run_path("/opt/hacze_scutelis/ips/ips-runtime.py")["addon_control"](ROOT, enabled=trusted)
    Handler.ips_trusted_supervisor = trusted
    options=load(ROOT/"options.json")
    if trusted and options.get("ips_notifications") is True:
        try:
            runpy.run_path("/opt/hacze_scutelis/ips/ips-notifications.py")["start"](
                ROOT,Handler.ips_control,options,SupervisorHTTP,os.getenv("SUPERVISOR_TOKEN"),
                runpy.run_path("/storage-guard-v011.py")["storage_status"])
        except (OSError,ValueError,RuntimeError,TypeError,KeyError):
            print("IPS notifications unavailable",flush=True)
    print("IPS authorization: "+("verified Supervisor" if trusted else "locked; Supervisor not verified"),flush=True)
    server = HTTPServer(("0.0.0.0", port), Handler)
    print(f"HACZE SCUTELIS INGRESS PORT {port}", flush=True)
    server.timeout = 2
    listener.start()
    running = True
    import time
    next_storage_check=0
    def shutdown(*_):
        global running
        running = False
    signal.signal(signal.SIGTERM, shutdown)
    signal.signal(signal.SIGINT, shutdown)
    try:
        while running:
            server.handle_request()
            now=time.monotonic()
            if now>=next_storage_check:
                next_storage_check=now+15
                follow_addresses()
                try:
                    scanner.tick(ROOT) or scanner.notice_strangers(ROOT)
                    notifier["check"](ROOT,announce_alerts,lambda ips: names.lookup(ROOT,ips),link=app_link,people=people)
                except (OSError,ValueError):
                    pass
                if Handler.ips_control.status()["process"]["state"]=="running":
                    Handler.ips_control.storage_check()
            if os.environ.get("HACZE_SCUTELIS_HEARTBEAT"):
                Path(os.environ["HACZE_SCUTELIS_HEARTBEAT"]).write_text("alive")
    finally:
        try:
            Handler.ips_control.shutdown()
        finally:
            server.server_close()
