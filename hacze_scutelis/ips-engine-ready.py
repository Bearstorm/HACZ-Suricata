"""Bounded read-only engine responsiveness check; does not prove forwarding."""
import json
import subprocess
import time

def wait_ready(status, socket, *, runner=subprocess.run, prefix=(), timeout=20, interval=0.25, clock=time.monotonic, sleep=time.sleep):
    if timeout<=0 or interval<=0:
        raise ValueError("Positive timeout and interval required")
    deadline=clock()+timeout
    while True:
        if status()["state"]!="running":
            raise RuntimeError("Engine exited before readiness")
        remaining=deadline-clock()
        if remaining<=0:
            raise TimeoutError("Engine socket readiness timeout")
        try:
            result=runner([*prefix,"suricatasc","-c","uptime",str(socket)],check=True,capture_output=True,text=True,timeout=min(2,remaining))
            reply=json.loads(result.stdout)
            if isinstance(reply,dict) and reply.get("return")=="OK" and status()["state"]=="running":
                return True
        except (OSError,ValueError,subprocess.SubprocessError):
            pass
        sleep(min(interval,max(0,deadline-clock())))
