"""Independent history worker; requires an explicitly selected IPS log directory."""
import runpy
import sqlite3
import time
import sys
from pathlib import Path
collect=runpy.run_path(str(Path(__file__).with_name("ips-history-collect.py")))["collect"]
def tick(log_dir,state_dir,*,min_free=5*1024**3):
    root=Path(state_dir)
    try:
        root.mkdir(mode=0o700,parents=True,exist_ok=True)
        return collect(Path(log_dir)/"eve.json",root/"history.sqlite",root/"cursor.json",min_free=min_free)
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
        time.sleep(2)
if __name__=="__main__": main()
