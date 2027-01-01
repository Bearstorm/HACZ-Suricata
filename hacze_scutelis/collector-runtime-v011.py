import runpy, sqlite3, json, os, sys, time
from pathlib import Path
collector=runpy.run_path(str(Path(__file__).with_name("incremental-collector-v011.py")))
collect=collector["collect"]
initialize=collector["initialize"]
OWN={"addresses":frozenset(),"at":None}

def own(now=None):
    """Addresses of this computer, asked again every minute."""
    now=time.monotonic() if now is None else now
    if OWN["at"] is None or now-OWN["at"]>=60:
        OWN.update(addresses=collector["visibility"]["own_addresses"](),at=now)
    return OWN["addresses"]

storage_status=runpy.run_path(str(Path(__file__).with_name("storage-guard-v011.py")))["storage_status"]
rotation=runpy.run_path(str(Path(__file__).with_name("log-rotation-v011.py")))

def maintain(root):
    try:
        rotation["rotate"](root)
        status=storage_status(root)
        rotation["prune"](root,status["log_bytes"],status["log_limit_bytes"])
    except (OSError,sqlite3.Error):
        print("HACZE SCUTELIS LOG ROTATION FAILED",flush=True)

def scan(directory, database, state=None):
    paths=sorted(Path(directory).glob("eve.json.*"),key=lambda p:p.stat().st_mtime)
    paths=[p for p in paths if p.is_file() and not p.is_symlink() and p.suffix not in (".gz",".xz",".zip")]
    active=Path(directory)/"eve.json"
    if active.is_file() and not active.is_symlink():
        paths.append(active)
    for p in paths:
        try:
            if not storage_status(Path(database).parent.parent)["collector_ok"]:
                print("HACZE SCUTELIS COLLECTOR STORAGE LIMIT",flush=True)
                return
            collect(p,database,lambda: storage_status(Path(database).parent.parent)["collector_ok"],state=state,own=own())
        except FileNotFoundError:
            continue

def summary(database):
    with sqlite3.connect(database) as db:
        total,high,medium,low,last=db.execute("SELECT COUNT(*),COUNT(CASE WHEN severity=1 THEN 1 END),COUNT(CASE WHEN severity=2 THEN 1 END),COUNT(CASE WHEN severity=3 THEN 1 END),MAX(timestamp) FROM alerts").fetchone()
        counters=dict(db.execute("SELECT name,value FROM counters"))
        return dict(alerts_total=total,alerts_high=high,alerts_medium=medium,alerts_low=low,alerts_other=total-high-medium-low,last_alert=last,packets_processed=counters.get("stats_kernel_packets"),packets_dropped=counters.get("stats_kernel_drops"))

def publish(path,status):
    path=Path(path)
    path.parent.mkdir(parents=True,exist_ok=True)
    tmp=path.with_suffix(".tmp")
    with tmp.open("w") as f:
        json.dump(status,f)
        f.flush()
        os.fsync(f.fileno())
    os.replace(tmp,path)

def cycle(directory, database, status_path, state=None):
    if not Path(database).is_file():
        if not storage_status(Path(database).parent.parent)["collector_ok"]:
            return False
        initialize(database)
    scan(directory,database,state)
    publish(status_path,summary(database))
    return True

def main():
    directory=Path("/data/logs")
    database="/data/events/events.sqlite"
    while True:
        state={}
        cycle(directory,database,"/data/events/status.json",state)
        maintain(directory.parent)
        if os.environ.get("HACZE_SCUTELIS_HEARTBEAT"):
            with open(os.environ["HACZE_SCUTELIS_HEARTBEAT"],"w") as heartbeat:
                heartbeat.write("alive")
        # Continue at once while unread events remain.
        time.sleep(0.2 if state.get("backlog") else 10)

if __name__=="__main__":
    main()
