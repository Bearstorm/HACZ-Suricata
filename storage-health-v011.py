import sqlite3, shutil
from pathlib import Path

def disk_status(root, minimum_free=5*1024**3, maximum_usage=None):
    usage=shutil.disk_usage(root)
    percent=100*usage.used/usage.total
    return {"free_bytes":usage.free,"used_percent":round(percent,2),"storage_ok":usage.free>=minimum_free and (maximum_usage is None or percent<maximum_usage)}

def database_check(path):
    if not Path(path).is_file():
        return {"database_present":False,"database_ok":None}
    with sqlite3.connect(path,timeout=10) as db:
        result=db.execute("PRAGMA quick_check").fetchall()
        checkpoint=db.execute("PRAGMA wal_checkpoint(PASSIVE)").fetchone()
        return {"database_present":True,"database_ok":result==[("ok",)],"checkpoint_busy":checkpoint[0],"wal_pages":checkpoint[1],"checkpointed_pages":checkpoint[2]}
