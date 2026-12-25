import hashlib, sqlite3, os, time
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
