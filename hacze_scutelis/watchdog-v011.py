import os,sys,time,signal,subprocess
from pathlib import Path

def supervise(command, heartbeat, timeout, poll=2):
    heartbeat=Path(heartbeat)
    heartbeat.unlink(missing_ok=True)
    env=dict(os.environ,HACZE_SCUTELIS_HEARTBEAT=str(heartbeat))
    p=subprocess.Popen(command,env=env,start_new_session=True)
    start=time.monotonic()
    try:
        while p.poll() is None:
            age=time.time()-heartbeat.stat().st_mtime if heartbeat.exists() else time.monotonic()-start
            if age>timeout:
                print("HACZE SCUTELIS WATCHDOG HEARTBEAT TIMEOUT",flush=True)
                return 124
            time.sleep(poll)
        return p.returncode
    finally:
        if p.poll() is None:
            os.killpg(p.pid,signal.SIGTERM)
            try:
                p.wait(timeout=10)
            except subprocess.TimeoutExpired:
                os.killpg(p.pid,signal.SIGKILL)
                p.wait()

if __name__=="__main__":
    name,timeout,*command=sys.argv[1:]
    while True:
        rc=supervise(command,"/tmp/hacze-scutelis-heartbeat-"+name,float(timeout))
        print("HACZE SCUTELIS WATCHDOG",name,rc,flush=True)
        time.sleep(15)
