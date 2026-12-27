"""Independent history worker; requires an explicitly selected IPS log directory."""
import runpy
import fcntl
import sqlite3
import shutil
import time
import sys
import os
from pathlib import Path
store=runpy.run_path(str(Path(__file__).with_name("ips-history-store.py")))
collect=runpy.run_path(str(Path(__file__).with_name("ips-history-collect.py")))["collect"]
def tick(log_dir,state_dir,*,min_free=5*1024**3,max_rows=10000,retention_days=30):
    root=Path(state_dir)
    try:
        root.mkdir(mode=0o700,parents=True,exist_ok=True)
        with (root/"collector.lock").open("a") as lock:
            try:
                fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
            except BlockingIOError:
                return {"state":"collector_busy","events":0}
            database=root/"history.sqlite"
            try:
                return collect(Path(log_dir)/"eve.json",database,root/"cursor.json",min_free=min_free,max_rows=max_rows,retention_days=retention_days)
            except FileNotFoundError:
                if database.is_file() and shutil.disk_usage(root).free>=min_free:
                    store["ingest"](database,[],max_rows=max_rows,retention_days=retention_days)
                return {"state":"waiting_for_eve","events":0}
    except FileNotFoundError:
        return {"state":"waiting_for_eve","events":0}
    except (OSError,ValueError,sqlite3.Error):
        return {"state":"history_error","events":0}
def main():
    if len(sys.argv)!=3:
        raise SystemExit("Usage: ips-history-service.py LOG_DIR STATE_DIR")
    last=None
    while True:
        status=tick(sys.argv[1],sys.argv[2])
        if status["state"]!=last:
            print("IPS history: "+status["state"],flush=True)
            last=status["state"]
        if status.get("oversized",0) or status.get("invalid",0):
            print("IPS history: skipped oversized=%d invalid=%d" % (status.get("oversized",0),status.get("invalid",0)),flush=True)
        if os.environ.get("HACZ_HEARTBEAT"):
            Path(os.environ["HACZ_HEARTBEAT"]).write_text("alive")
        time.sleep(2)
if __name__=="__main__": main()
