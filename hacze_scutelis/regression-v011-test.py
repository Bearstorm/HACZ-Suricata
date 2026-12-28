import ast, json, os, runpy, sqlite3, sys, tempfile, time
from pathlib import Path
from unittest.mock import Mock
here=Path(__file__).parent
def load(name): return runpy.run_path(str(here/name))
guard=load("storage-guard-v011.py")["storage_status"]
g=guard.__globals__
g["health"]["disk_status"]=lambda *a,**k: {"free_bytes":6*1024**3,"storage_ok":True}
collect=load("incremental-collector-v011.py")["collect"]
eligible=load("log-rotation-v011.py")["eligible"]
budget=load("diagnostic-budget-v011.py")["budget"]
supervise=load("watchdog-v011.py")["supervise"]
with tempfile.TemporaryDirectory() as d:
    root=Path(d); (root/"logs").mkdir(); (root/"events").mkdir()
    p=root/"logs/eve.json.1"; db=root/"events/events.sqlite"
    p.write_text("".join(json.dumps({"event_type":"alert","timestamp":str(i),"alert":{"severity":1,"signature_id":i}})+"\n" for i in range(10)))
    os.utime(p,(time.time()-40*86400,)*2)
    assert not eligible(p,db)
    n=iter([True]*3+[False])
    assert collect(p,str(db),lambda:next(n,False))==3
    assert not eligible(p,db)
    assert collect(p,str(db))==10
    assert collect(p,str(db))==10
    assert eligible(p,db)
    with p.open("a") as f: f.write("{}\n")
    assert not eligible(p,db)
    big=root/"logs/backlog.json"
    big.write_text("".join(json.dumps({"event_type":"alert","timestamp":str(i),"alert":{"severity":3,"signature_id":i}})+"\n" for i in range(5000)))
    state={}
    assert collect(big,str(root/"events/backlog.sqlite"),budget_seconds=0,state=state)==128 and state["backlog"]
    state={}
    assert collect(big,str(root/"events/backlog.sqlite"),budget_seconds=60,state=state)==5000 and not state
    big.unlink(); (root/"events/backlog.sqlite").unlink()
    rot=load("log-rotation-v011.py")
    r2=root/"rot"; (r2/"logs").mkdir(parents=True)
    rdb=str(r2/"events/events.sqlite"); live=r2/"logs/eve.json"
    live.write_text(json.dumps({"event_type":"alert","timestamp":"1","alert":{"severity":3,"signature_id":1}})+"\n")
    calls=[]
    assert not rot["rotate"](r2,lambda:calls.append(1),rotate_bytes=10**9)
    assert rot["rotate"](r2,lambda:calls.append(1),rotate_bytes=1) and calls and not live.exists()
    old=next((r2/"logs").glob("eve.json.*"))
    os.utime(old,(time.time()-7200,)*2)
    collect(old,rdb,batch_lines=1,budget_seconds=60)
    live.write_text("")
    assert rot["prune"](r2,100,1000)==[] and old.exists()
    with old.open("a") as f: f.write("{}\n")
    os.utime(old,(time.time()-7200,)*2)
    assert rot["prune"](r2,900,1000)==[] and old.exists()
    collect(old,rdb)
    assert rot["prune"](r2,900,1000)==[old.name] and not old.exists()
    (r2/"options.json").write_text('{"log_limit_gb": 10}')
    assert guard(r2)["log_limit_bytes"]==10*1024**3
    assert guard(root)["storage_ok"]
    q=root/"logs/large"
    with q.open("wb") as f: f.truncate(1024**3)
    assert not guard(root)["storage_ok"] and guard(root)["collector_ok"]
    q.unlink()
    with (root/"events/events.sqlite-extra").open("wb") as f: f.truncate(2*1024**3)
    assert not guard(root)["collector_ok"]
    (root/"events/events.sqlite-extra").unlink()
    g["health"]["disk_status"]=lambda *a,**k: {"free_bytes":4*1024**3,"storage_ok":False}
    assert not guard(root)["storage_ok"] and not guard(root)["collector_ok"]
    assert budget({"log_bytes":1024**3,"free_bytes":6*1024**3})==0
    assert budget({"log_bytes":0,"free_bytes":5*1024**3})==0
    assert budget({"log_bytes":0,"free_bytes":6*1024**3})==16*1024**2
    assert supervise([sys.executable,"-c","pass"],root/"heartbeat",2,.02)==0
    assert supervise([sys.executable,"-c","import time; time.sleep(20)"],root/"heartbeat",.3,.02)==124
    assert supervise([sys.executable,"-c","import os,time; from pathlib import Path; p=Path(os.environ['HACZE_SCUTELIS_HEARTBEAT']); [(p.touch(),time.sleep(.05)) for _ in range(20)]"],root/"heartbeat",.5,.02)==0
tree=ast.parse((here/"mqtt-status-v011.py").read_text())
fn=next(n for n in tree.body if isinstance(n,ast.FunctionDef) and n.name=="publish_checked")
client=Mock(); info=client.publish.return_value; info.rc=0; info.is_published.return_value=True
ns={"client":client,"mqtt":Mock(MQTT_ERR_SUCCESS=0)}
exec(compile(ast.Module(body=[fn],type_ignores=[]),"<mqtt-test>","exec"),ns)
publish=ns["publish_checked"]
assert publish("test","payload",qos=1) is info
for rc,ack,exc in [(0,False,TimeoutError),(4,False,RuntimeError)]:
    info.rc=rc; info.is_published.return_value=ack
    try: publish("test","payload",qos=1)
    except exc: pass
    else: raise AssertionError("publish failure not detected")
info.rc=0; info.is_published.return_value=True
assert publish("test","payload",qos=1) is info
print("HACZE_SCUTELIS_EXTENDED_REGRESSION_PASSED")

# Verify heartbeat is written only after acknowledged status and availability.
loop=next(n for n in tree.body if isinstance(n,ast.While))
assert not any(isinstance(n,ast.If) for n in loop.body), "unconditional heartbeat"
try_node=next(n for n in loop.body if isinstance(n,ast.Try))
assert any(isinstance(n,ast.If) and "HACZE_SCUTELIS_HEARTBEAT" in ast.unparse(n.test) for n in try_node.body)
