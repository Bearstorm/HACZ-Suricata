import runpy
import subprocess
import sys
import time
from pathlib import Path

# Only used inside the disposable CI container and its test namespaces.
directory=Path(sys.argv[1])
controller=runpy.run_path(str(Path(__file__).with_name("ips-process.py")))["ProcessController"]
def run(*args, **kwargs):
    return subprocess.run(args,check=True,timeout=30,**kwargs)
prefix=["ip","netns","exec","haczips"]
config=str(directory/"config.yaml")
with (directory/"process.log").open("w") as log:
    owner_class=runpy.run_path(str(Path(__file__).with_name("ips-owner.py")))["Ownership"]
    lock_path=directory/"engine-test.lock"
    def spawn(argv, **kwargs):
        return subprocess.Popen(argv,stdout=log,stderr=subprocess.STDOUT,**kwargs)
    def validate_in_namespace(argv, **kwargs):
        return subprocess.run(prefix+argv,**kwargs)
    process=controller(spawn,lock_path=lock_path)
    try:
        process.start_candidate(config,directory/"test.rules",directory,runner=validate_in_namespace,prefix=prefix)
        print("Candidate validated and launched through controller",flush=True)
        wait_ready=runpy.run_path(str(Path(__file__).with_name("ips-engine-ready.py")))["wait_ready"]
        wait_ready(process.status,directory/"command.sock",prefix=prefix)
        print("IPS engine socket responsiveness verified",flush=True)
        # Closing the parent's descriptor models loss of its lock reference.
        process._owner.release()
        contender=owner_class(lock_path)
        try:
            contender.acquire()
        except BlockingIOError:
            print("Engine retained inherited ownership lock",flush=True)
        else:
            contender.release()
            raise AssertionError("Engine did not retain inherited ownership lock")
        run("ip","netns","exec","haczleft","arping","-c","2","-w","4","-I","left0","198.18.0.2")
        blocked=subprocess.run(["ip","netns","exec","haczleft","ping","-c","2","-W","1","198.18.0.2"],timeout=10)
        assert blocked.returncode==1,"Expected ICMP packet loss"
        # Exercise the production collector and actual command socket while
        # the isolated engine is still running.
        history=runpy.run_path("/opt/hacz-ips/ips-history-service.py")
        state=directory/"rotation-test"
        eve=directory/"eve.json"
        pending=directory/"eve.json.pending"
        deadline=time.monotonic()+15
        while not eve.exists() or eve.stat().st_size==0:
            assert time.monotonic()<deadline,"EVE not flushed"
            time.sleep(.2)
        def reopen():
            import json
            response=subprocess.check_output([*prefix,"suricatasc","-c","reopen-log-files",str(directory/"command.sock")],timeout=10)
            return json.loads(response).get("return")=="OK"
        result=history["tick"](directory,state,min_free=0,rotate_bytes=1,reopen=reopen)
        assert result["state"]=="rotation_pending",result
        deadline=time.monotonic()+15
        while pending.exists():
            result=history["tick"](directory,state,min_free=0,reopen=reopen)
            assert result["state"] in ("ok","rotation_pending","rotation_draining"),result
            assert time.monotonic()<deadline,"Old EVE inode not drained"
            time.sleep(.2)
        assert eve.is_file(),"New EVE file missing"
        store=runpy.run_path("/opt/hacz-ips/ips-history-store.py")
        assert store["read"](state/"history.sqlite","blocked",signature_id=990001)
        # Generate another blocked event after reopening, and preserve the
        # existing outer lab assertions against the current EVE file.
        blocked=subprocess.run(["ip","netns","exec","haczleft","ping","-c","2","-W","1","198.18.0.2"],timeout=10)
        assert blocked.returncode==1
        deadline=time.monotonic()+15
        while True:
            result=history["tick"](directory,state,min_free=0)
            assert result["state"]=="ok",result
            if result["events"]>0:
                break
            assert time.monotonic()<deadline,"Post-rotation EVE not collected"
            time.sleep(.2)
        print("Actual Suricata EVE rotation and continued ingestion verified",flush=True)
        server=["ip","netns","exec","haczright",sys.executable,"-c",'import socket; s=socket.socket(socket.AF_INET,socket.SOCK_DGRAM); s.bind(("198.18.0.2",19001)); s.settimeout(8); data,addr=s.recvfrom(1024); assert data==b"HACZ benign"; s.sendto(data,addr)']
        with subprocess.Popen(server) as receiver:
            time.sleep(1)
            run("ip","netns","exec","haczleft",sys.executable,"-c",'import socket; s=socket.socket(socket.AF_INET,socket.SOCK_DGRAM); s.settimeout(5); s.sendto(b"HACZ benign",("198.18.0.2",19001)); assert s.recvfrom(1024)[0]==b"HACZ benign"')
            assert receiver.wait(timeout=10)==0
        (directory/"source.rules").write_bytes((directory/"test.rules").read_bytes())
        run(*prefix,sys.executable,"hacz_suricata/ips-emergency.py",str(directory/"source.rules"),config,str(directory/"test.rules"),str(directory/"command.sock"))
        assert process.status()["state"]=="running"
        run("ip","netns","exec","haczleft","ping","-c","2","-W","2","198.18.0.2")
        time.sleep(3)
    finally:
        result=process.stop(timeout=15)
    assert result=={"state":"exited","exit_code":0},result
    with owner_class(lock_path):
        print("Engine ownership released after shutdown",flush=True)
    print("IPS controller clean shutdown verified")

# Exercise an actual controller exit after a second, validated engine launch.
# The outer lab remains responsible for terminating the orphaned test engine.
import os
import signal
crash_lock=directory/"crash-test.lock"
crash_pid=directory/"crash-test.pid"
crash_socket=directory/"command.sock"
# Remove only the stale socket from the completed isolated lab session.
if crash_socket.exists():
    assert crash_socket.is_socket()
    crash_socket.unlink()
script = """
import os, runpy, subprocess, sys
from pathlib import Path
directory=Path(sys.argv[1])
module=Path(sys.argv[2])
Controller=runpy.run_path(str(module/"ips-process.py"))["ProcessController"]
wait_ready=runpy.run_path(str(module/"ips-engine-ready.py"))["wait_ready"]
prefix=["ip","netns","exec","haczips"]
def spawn(argv, **kwargs):
    child=subprocess.Popen(argv,**kwargs)
    (directory/"crash-test.pid").write_text(str(child.pid))
    return child
def validate(argv, **kwargs):
    return subprocess.run(prefix+argv,**kwargs)
controller=Controller(spawn=spawn,lock_path=directory/"crash-test.lock")
controller.start_candidate(directory/"config.yaml",directory/"test.rules",directory,runner=validate,prefix=prefix)
wait_ready(controller.status,directory/"command.sock",prefix=prefix)
os._exit(17)
"""
with (directory/"process.log").open("a") as log:
    try:
        parent=subprocess.run([sys.executable,"-c",script,str(directory),str(Path(__file__).resolve().parent)],stdout=log,stderr=subprocess.STDOUT,timeout=240)
        assert parent.returncode==17,parent.returncode
        replacement=controller(lock_path=crash_lock)
        assert replacement.recovery_required()
        try:
            replacement.acknowledge_recovery()
        except BlockingIOError:
            print("Live Suricata prevents recovery after controller crash",flush=True)
        else:
            raise AssertionError("Recovery allowed while orphaned engine remains alive")
        run(*prefix,"suricatasc","-c","uptime",str(crash_socket))
    finally:
        if crash_pid.exists():
            pid=int(crash_pid.read_text())
            try:
                os.kill(pid,signal.SIGTERM)
            except ProcessLookupError:
                pass
            deadline=time.monotonic()+15
            while True:
                probe=owner_class(crash_lock)
                try:
                    probe.acquire()
                except BlockingIOError:
                    if time.monotonic()>=deadline:
                        try:
                            os.kill(pid,signal.SIGKILL)
                        except ProcessLookupError:
                            pass
                        raise RuntimeError("Orphaned lab engine failed to stop")
                    time.sleep(.1)
                else:
                    probe.release()
                    break
    assert replacement.recovery_required()
    assert replacement.acknowledge_recovery()
    assert not controller(lock_path=crash_lock).recovery_required()
    print("Persistent recovery after actual controller crash verified with Suricata",flush=True)
