from pathlib import Path
import json
import runpy
limits=runpy.run_path(str(Path(__file__).with_name("storage-limits-v011.py")))
health=runpy.run_path(str(Path(__file__).with_name("storage-health-v011.py")))
def log_limit(root):
    """Limit chosen in the app options; the built-in value applies otherwise."""
    try:
        value=json.loads((Path(root)/"options.json").read_text()).get("log_limit_gb")
    except (OSError,ValueError,AttributeError):
        value=None
    if type(value) is int and 1<=value<=100:
        return value*1024**3
    return limits["LOG_LIMIT_BYTES"]
def storage_status(root):
    root=Path(root)
    logs=sum(p.stat().st_size for directory in ("logs","selftest","ips-runtime") for p in (root/directory).rglob("*") if p.is_file() and not p.is_symlink())
    logs+=sum(p.stat().st_size for p in (root/"ips-history").glob("rotation-tail.bin") if p.is_file() and not p.is_symlink())
    logs+=sum(p.stat().st_size for p in (root/"status").glob("ips-audit.*") if p.is_file() and not p.is_symlink())
    db=sum(p.stat().st_size for directory,pattern in (("events","events.sqlite*"),("ips-history","history.sqlite*")) for p in (root/directory).glob(pattern) if p.is_file() and not p.is_symlink())
    free=health["disk_status"](root,minimum_free=limits["MINIMUM_FREE_BYTES"])
    limit=log_limit(root)
    return dict(log_limit_bytes=limit,log_bytes=logs,database_bytes=db,free_bytes=free["free_bytes"],collector_ok=free["storage_ok"] and db<limits["DATABASE_LIMIT_BYTES"],storage_ok=free["storage_ok"] and logs<limit and db<limits["DATABASE_LIMIT_BYTES"])

if __name__ == "__main__":
    import json, sys
    status=storage_status(sys.argv[1])
    print(json.dumps(status))
    sys.exit(0 if status["storage_ok"] else 1)
