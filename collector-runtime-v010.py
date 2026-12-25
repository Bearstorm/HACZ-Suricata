import runpy, sqlite3, json, os, sys, time
from pathlib import Path
collect=runpy.run_path(str(Path(__file__).with_name("incremental-collector-v010.py")))["collect"]

def scan(directory, database):
    paths=sorted(Path(directory).glob("eve.json.*"),key=lambda p:p.stat().st_mtime)
    paths=[p for p in paths if p.is_file() and not p.is_symlink() and p.suffix not in (".gz",".xz",".zip")]
    active=Path(directory)/"eve.json"
    if active.is_file() and not active.is_symlink():
        paths.append(active)
    for p in paths:
        try:
            collect(p,database)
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

def main():
    directory=Path("/data/logs")
    database="/data/events/events.sqlite"
    while True:
        if any(p.is_file() and p.stat().st_size>0 for p in directory.glob("eve.json*")):
            scan(directory,database)
            if Path(database).is_file():
                publish("/data/events/status.json",summary(database))
        time.sleep(10)

if __name__=="__main__":
    main()
