from pathlib import Path
import runpy
limits=runpy.run_path(str(Path(__file__).with_name("storage-limits-v011.py")))
health=runpy.run_path(str(Path(__file__).with_name("storage-health-v011.py")))
def storage_status(root):
    root=Path(root)
    logs=sum(p.stat().st_size for directory in ("logs","selftest","ips-runtime") for p in (root/directory).rglob("*") if p.is_file() and not p.is_symlink())
    logs+=sum(p.stat().st_size for p in (root/"ips-history").glob("rotation-tail.bin") if p.is_file() and not p.is_symlink())
    logs+=sum(p.stat().st_size for p in (root/"status").glob("ips-audit.*") if p.is_file() and not p.is_symlink())
    db=sum(p.stat().st_size for directory,pattern in (("events","events.sqlite*"),("ips-history","history.sqlite*")) for p in (root/directory).glob(pattern) if p.is_file() and not p.is_symlink())
    free=health["disk_status"](root,minimum_free=limits["MINIMUM_FREE_BYTES"])
    return dict(log_bytes=logs,database_bytes=db,free_bytes=free["free_bytes"],collector_ok=free["storage_ok"] and db<limits["DATABASE_LIMIT_BYTES"],storage_ok=free["storage_ok"] and logs<limits["LOG_LIMIT_BYTES"] and db<limits["DATABASE_LIMIT_BYTES"])

if __name__ == "__main__":
    import json, sys
    status=storage_status(sys.argv[1])
    print(json.dumps(status))
    sys.exit(0 if status["storage_ok"] else 1)
