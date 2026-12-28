import hashlib, sqlite3, os, subprocess, time
from pathlib import Path

def eligible(path, database, age=30*86400):
    path=Path(path)
    if path.is_symlink() or not path.is_file() or not path.name.startswith("eve.json.") or not Path(database).is_file():
        return False
    with path.open("rb") as f:
        s=os.fstat(f.fileno())
        if time.time()-s.st_mtime<age:
            return False
        with sqlite3.connect(database) as db:
            row=db.execute("SELECT pos,anchor FROM offsets WHERE device=? AND inode=?",(s.st_dev,s.st_ino)).fetchone()
        if not row or row[0]!=s.st_size:
            return False
        f.seek(max(0,s.st_size-256))
        return hashlib.sha256(f.read(256)).hexdigest()==row[1]

def candidates(root):
    root=Path(root)
    return [str(p) for p in (root/"logs").glob("eve.json.*") if eligible(p,root/"events"/"events.sqlite")]

SOCKET="/run/scutelis-capture.sock"
ROTATE_BYTES=256*1024**2
SIDE_LOG_BYTES=64*1024**2

def reopen(socket=SOCKET):
    try:
        subprocess.run(["suricatasc","-c","reopen-log-files",socket],check=True,capture_output=True,timeout=30)
        return True
    except (OSError,subprocess.SubprocessError):
        return False

def rotate(root, reopener=reopen, rotate_bytes=ROTATE_BYTES, side_bytes=SIDE_LOG_BYTES):
    """Start new log files once the current ones are large."""
    logs=Path(root)/"logs"
    eve=logs/"eve.json"
    changed=False
    if eve.is_file() and not eve.is_symlink() and eve.stat().st_size>=rotate_bytes:
        os.rename(eve,logs/("eve.json.%d"%time.time_ns()))
        changed=True
    # Text copies of data already present in eve.json; keep one previous file.
    for name in ("fast.log","stats.log"):
        p=logs/name
        if p.is_file() and not p.is_symlink() and p.stat().st_size>=side_bytes:
            os.replace(p,logs/(name+".old"))
            changed=True
    # A missing eve.json means an earlier reopen did not happen.
    if changed or (not eve.exists() and any(logs.glob("eve.json.*"))):
        reopener()
    return changed

def prune(root, log_bytes, limit):
    """Delete the oldest fully collected files while logs exceed 80 % of the limit."""
    root=Path(root)
    database=root/"events"/"events.sqlite"
    target=limit*8//10
    removed=[]
    # Without a new eve.json the capture may still write to the renamed file.
    age=60 if (root/"logs"/"eve.json").exists() else 3600
    for p in sorted((root/"logs").glob("eve.json.*"),key=lambda p:p.stat().st_mtime):
        if log_bytes<=target:
            break
        if not eligible(p,database,age):
            continue
        s=p.stat()
        p.unlink()
        with sqlite3.connect(database,timeout=30) as db:
            db.execute("DELETE FROM offsets WHERE device=? AND inode=?",(s.st_dev,s.st_ino))
        log_bytes-=s.st_size
        removed.append(p.name)
    return removed
