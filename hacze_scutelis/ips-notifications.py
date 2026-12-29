"""Opt-in HA persistent notifications. Only the dedicated worker performs I/O."""
import datetime
import http.client
import json
import os
from pathlib import Path
import runpy
import sqlite3
import tempfile
import threading
import time

read_history=runpy.run_path(str(Path(__file__).with_name("ips-history-store.py")))["read"]
MESSAGES={
    "engine":("IPS engine failure. Review recovery.","Zlyhanie IPS, skontrolujte obnovu."),
    "storage":("Critical storage pressure.","Kritický stav úložiska."),
    "history":("IPS history paused or unavailable.","História IPS je pozastavená alebo nedostupná."),
    "incident":("Critical IPS incident. Review local history.","Kritický incident IPS. Skontrolujte históriu."),
}

def limits(opts):
    if opts.get("mode")!="ips" or opts.get("ips_notifications") is not True:
        return None
    minutes=opts.get("ips_notify_cooldown_minutes",15)
    count=opts.get("ips_notify_hourly_limit",6)
    if type(minutes) is not int or not 1<=minutes<=1440 or type(count) is not int or not 1<=count<=60:
        return None
    return minutes*60,count

def post(factory,token,kind,language="en"):
    if not token or kind not in MESSAGES:
        return False
    connection=factory("supervisor",timeout=4)
    try:
        body=json.dumps({"title":"HACZE SCUTELIS","message":MESSAGES[kind][1 if language=="sk" else 0],
                         "notification_id":"hacze_scutelis_ips_"+kind})
        connection.request("POST","/core/api/services/persistent_notification/create",body,
                           {"Authorization":"Bearer "+token,"Content-Type":"application/json"})
        return connection.getresponse().status==200
    finally:
        connection.close()

def conditions(root,status,now,storage_ok):
    result={}
    if status["recovery_required"] or status.get("policy_outcome")=="start_failed":
        result["engine"]="failure"
    if not storage_ok or status["storage_pressure"]:
        result["storage"]="pressure"
    if status["process"]["state"]!="running":
        return result
    directory=root/"ips-history"
    try:
        health=json.loads((directory/"health.json").read_text())
        if health["paused"] or not 0<=now-health["time"]<=90:
            result["history"]="paused"
    except (OSError,ValueError,TypeError,KeyError):
        result["history"]="unavailable"
    try:
        since=datetime.datetime.fromtimestamp(now-120,datetime.timezone.utc).isoformat()
        events=read_history(directory/"history.sqlite",severity=1,since=since,limit=1)
        if events:
            result["incident"]=events[0]["timestamp"]
    except (OSError,sqlite3.Error,ValueError,KeyError,TypeError):
        # A fresh engine need not have an event database yet.
        if (directory/"history.sqlite").exists():
            result["history"]="unavailable"
    return result

class Dispatcher:
    def __init__(self,path,settings):
        self.path=path
        self.cooldown,self.hourly=settings
        self.attempts=[]
        self.sent={}
        try:
            if path.is_symlink() or path.stat().st_size>16384:
                raise ValueError("Invalid notification state")
            data=json.loads(path.read_text())
            self.attempts=data["attempts"]
            self.sent=data["sent"]
            if (not isinstance(self.sent,dict) or not isinstance(self.attempts,list)
                    or len(self.attempts)>60 or any(type(t) not in (int,float) or k not in MESSAGES for t,k in self.attempts)):
                raise ValueError("Invalid notification state")
        except FileNotFoundError:
            pass

    def save(self):
        fd,name=tempfile.mkstemp(dir=self.path.parent,prefix=".notify-")
        try:
            with os.fdopen(fd,"w") as f:
                json.dump(dict(attempts=self.attempts,sent=self.sent),f)
                f.flush()
                os.fsync(f.fileno())
            os.replace(name,self.path)
        finally:
            Path(name).unlink(missing_ok=True)

    def poll(self,current,now,send):
        self.attempts=[(t,k) for t,k in self.attempts if now-t<max(3600,self.cooldown)]
        previous=dict(self.sent)
        self.sent={k:v for k,v in previous.items() if k in current}
        if self.sent!=previous:
            self.save()
        if sum(now-t<3600 for t,_ in self.attempts)>=self.hourly:
            return
        for kind,value in current.items():
            if self.sent.get(kind)==value or any(k==kind and now-t<self.cooldown for t,k in self.attempts):
                continue
            self.attempts.append((now,kind))
            self.save()  # Reserve the attempt before I/O, including failed requests.
            if send(kind):
                self.sent[kind]=value
                self.save()
            else:
                print("IPS notification rejected: "+kind,flush=True)
            return

def start(root,control,options,factory,token,storage):
    settings=limits(options)
    if not settings or not token:
        return None
    def worker():
        try:
            queue=Dispatcher(root/"status/ips-notifications.json",settings)
        except (OSError,ValueError,KeyError,TypeError):
            print("IPS notifications unavailable: invalid rate state",flush=True)
            return
        while True:
            try:
                now=time.time()
                current=conditions(root,control.status(),now,storage(root)["storage_ok"])
                queue.poll(current,now,lambda kind:post(factory,token,kind,options.get("language")))
            except (OSError,http.client.HTTPException,ValueError,KeyError,TypeError,RuntimeError):
                print("IPS notification worker: delivery or status unavailable",flush=True)
            time.sleep(30)
    thread=threading.Thread(target=worker,daemon=True,name="ips-notifications")
    thread.start()
    return thread
