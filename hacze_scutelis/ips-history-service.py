"""Independent history worker; requires an explicitly selected IPS log directory."""
import runpy
import fcntl
import sqlite3
import shutil
import time
import sys
import os
import json
import subprocess
from pathlib import Path
store=runpy.run_path(str(Path(__file__).with_name("ips-history-store.py")))
collect=runpy.run_path(str(Path(__file__).with_name("ips-history-collect.py")))["collect"]
def request_reopen(log_dir,reopen=None):
    if reopen is not None:
        if reopen() is False:
            raise RuntimeError("reopen rejected")
        return
    response=subprocess.run(["suricatasc","-c","reopen-log-files",str(log_dir/"command.sock")],check=True,capture_output=True,timeout=10)
    # suricatasc versions may print a human-readable response rather than JSON.
    # A successful command is not proof of rotation: tick checks the old inode.
    raw=response.stdout.decode("utf-8",errors="replace").strip()
    try:
        reply=json.loads(raw)
    except ValueError:
        if raw=="Success:" or raw.startswith("Success: "):
            return
        raise RuntimeError("Unrecognized reopen response")
    if not isinstance(reply,dict) or reply.get("return")!="OK":
        raise RuntimeError("reopen rejected")

def inode_open(info):
    opened=False
    for proc in Path("/proc").glob("[0-9]*/fd"):
        try:
            for fd in proc.iterdir():
                try:
                    s=fd.stat()
                    if (s.st_dev,s.st_ino)==(info.st_dev,info.st_ino):
                        opened=True
                        break
                except FileNotFoundError:
                    continue
        except FileNotFoundError:
            continue
        except PermissionError:
            opened=True
        if opened: break
    return opened

def fully_consumed(path,cursor):
    if path.is_symlink() or not path.is_file():
        return False
    info=path.stat()
    try:
        prior=json.loads(cursor.read_text())
    except (OSError,ValueError):
        return False
    return (isinstance(prior,dict)
            and prior.get("identity")==[info.st_dev,info.st_ino]
            and prior.get("offset")==info.st_size
            and not prior.get("skipping"))

def rotate_consumed(log_dir,cursor,*,limit=64*1024**2,reopen=None):
    """Rotate a fully ingested EVE file; preserve the old inode until drained."""
    log_dir=Path(log_dir)
    eve=log_dir/"eve.json"
    pending=log_dir/"eve.json.pending"
    if pending.exists() or not eve.is_file() or eve.is_symlink():
        return False
    info=eve.stat()
    if info.st_size<limit:
        return False
    prior=json.loads(Path(cursor).read_text())
    if prior.get("identity")!=[info.st_dev,info.st_ino] or prior.get("offset")!=info.st_size or prior.get("skipping"):
        return False
    # Rename without truncation. Suricata may continue writing the old inode.
    # A later tick drains it before collecting the new file.
    eve.rename(pending)
    try:
        request_reopen(log_dir,reopen)
    except (OSError,subprocess.SubprocessError,RuntimeError,ValueError):
        # Keep both paths intact; subsequent ticks must not delete pending data.
        return False
    return True

def pressure_redirect(log_dir,root,pressure,*,reopen=None):
    """Preserve existing bytes; redirect future EVE writes only.
    The fixed /dev/null link is also the persistent pause marker.
    Reopen is lazy in Suricata 7; never signal or stop the engine.
    """
    eve=log_dir/"eve.json"
    saved=log_dir/"eve.json.pressure"
    retry=root/"pressure.retry"
    if eve.is_symlink() and os.readlink(eve)!="/dev/null":
        raise ValueError("Unexpected EVE symlink")
    paused=eve.is_symlink()
    if not ((log_dir/"command.sock").is_socket() or reopen is not None):
        return paused
    changed=False
    if pressure and not paused:
        if eve.exists():
            if not eve.is_file() or saved.exists() or saved.is_symlink():
                raise RuntimeError("Cannot preserve EVE during pressure")
            eve.rename(saved)
        eve.symlink_to("/dev/null")
        paused=True
        changed=True
    elif not pressure and paused:
        # Keep the paused target until the preserved inode is closed.
        if saved.exists() and inode_open(saved.stat()):
            pressure=True
        else:
            eve.unlink()
            paused=False
            changed=True
    if changed or paused or retry.exists():
        now=time.time()
        if changed or not retry.exists() or not 0<=now-retry.stat().st_mtime<30:
            retry.touch()
            try:
                request_reopen(log_dir,reopen)
            except (OSError,subprocess.SubprocessError,RuntimeError,ValueError):
                return paused
            if not paused:
                retry.unlink(missing_ok=True)
    return paused

def tick(log_dir,state_dir,*,min_free=5*1024**3,max_rows=10000,retention_days=30,rotate_bytes=64*1024**2,reopen=None,pressure_limit=None):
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
                log_dir=Path(log_dir)
                eve=log_dir/"eve.json"
                pending=log_dir/"eve.json.pending"
                cursor=root/"cursor.json"
                saved=log_dir/"eve.json.pressure"
                if pressure_limit is not None:
                    free=shutil.disk_usage(root).free
                    used=sum(p.stat().st_size for p in (eve,pending,saved) if not p.is_symlink() and p.is_file())
                    paused=pressure_redirect(log_dir,root,free<min_free or used>=pressure_limit,reopen=reopen)
                else:
                    paused=False
                target=pending if pending.is_file() else saved if saved.is_file() else eve
                if target.is_symlink():
                    if paused and os.readlink(target)=="/dev/null":
                        return {"state":"logging_paused","events":0}
                    raise ValueError("Unsafe EVE path")
                result=collect(target,database,cursor,min_free=min_free,max_rows=max_rows,retention_days=retention_days)
                if result["state"]=="storage_guard":
                    # No SQLite writes under pressure. Reclaim only a closed
                    # pending inode whose full ingestion was already committed.
                    if target in (pending,saved) and fully_consumed(target,cursor) and not inode_open(target.stat()):
                        size=target.stat().st_size
                        target.unlink()
                        cursor.unlink(missing_ok=True)
                        (root/"reopen.retry").unlink(missing_ok=True)
                        result["reclaimed_bytes"]=size
                    elif not paused and target==eve and fully_consumed(eve,cursor) and ((log_dir/"command.sock").is_socket() or reopen is not None):
                        rotate_consumed(log_dir,cursor,limit=1,reopen=reopen)
                        if pending.exists():
                            (root/"reopen.retry").touch()
                    return result
                if result["state"]!="ok":
                    return result
                if target in (pending,saved):
                    retry=root/"reopen.retry"
                    # Do not discard a renamed file while any process still has it open.
                    # The addon runs in its own PID namespace.
                    info=target.stat()
                    opened=inode_open(info)
                    if not opened and (result.get("offset")!=info.st_size or result.get("skipping")):
                        # Only a closed inode can have a terminal incomplete record.
                        # Preserve the remaining bytes instead of silently discarding them.
                        offset=result.get("offset",0)
                        remaining=info.st_size-offset
                        if 0<=remaining<=65536:
                            with target.open("rb") as tail:
                                tail.seek(offset)
                                data=tail.read(65537)
                            if b"\n" not in data and len(data)==remaining:
                                import tempfile
                                # At most one bounded diagnostic tail; no unbounded archive.
                                fd,name=tempfile.mkstemp(prefix=".tail-",dir=root)
                                try:
                                    with os.fdopen(fd,"wb") as out:
                                        out.write(data)
                                        out.flush()
                                        os.fsync(out.fileno())
                                    os.replace(name,root/"rotation-tail.bin")
                                finally:
                                    if os.path.exists(name): os.unlink(name)
                                result["terminal_tail_bytes"]=remaining
                                result["offset"]=info.st_size
                                result["skipping"]=False
                    if not opened and result.get("offset")==info.st_size and not result.get("skipping"):
                        cursor.unlink(missing_ok=True)
                        target.unlink()
                        retry.unlink(missing_ok=True)
                    elif opened:
                        # Rate-limit retries across worker restarts; preserve pending on failure.
                        now=time.time()
                        if not retry.exists() or not 0<=now-retry.stat().st_mtime<30:
                            retry.touch()
                            try:
                                request_reopen(log_dir,reopen)
                            except (OSError,subprocess.SubprocessError,RuntimeError,ValueError):
                                pass
                        result["state"]="rotation_pending"
                    elif result.get("offset")!=info.st_size or result.get("skipping"):
                        result["state"]="rotation_draining"
                elif not paused and ((log_dir/"command.sock").is_socket() or reopen is not None):
                    rotate_consumed(log_dir,cursor,limit=rotate_bytes,reopen=reopen)
                    if pending.exists():
                        (root/"reopen.retry").touch()
                        result["state"]="rotation_pending"
                if paused:
                    result["logging_paused"]=True
                return result
            except FileNotFoundError:
                if database.is_file() and shutil.disk_usage(root).free>=min_free:
                    store["ingest"](database,[],max_rows=max_rows,retention_days=retention_days)
                return {"state":"waiting_for_eve","events":0}
    except FileNotFoundError:
        return {"state":"waiting_for_eve","events":0}
    except (OSError,ValueError,RuntimeError,sqlite3.Error):
        return {"state":"history_error","events":0}
def publish_health(directory,status):
    import tempfile
    directory=Path(directory)
    try:
        directory.mkdir(exist_ok=True,parents=True)
        fd,name=tempfile.mkstemp(dir=directory,prefix=".health-")
        try:
            with os.fdopen(fd,"w") as stream:
                json.dump(dict(time=time.time(),state=status["state"],
                               paused=bool(status.get("logging_paused") or status["state"] in ("storage_guard","logging_paused","history_error"))),stream)
            os.replace(name,directory/"health.json")
        finally:
            Path(name).unlink(missing_ok=True)
    except OSError:
        pass

def main():
    if len(sys.argv)!=3:
        raise SystemExit("Usage: ips-history-service.py LOG_DIR STATE_DIR")
    last=None
    while True:
        status=tick(sys.argv[1],sys.argv[2],pressure_limit=1024**3)
        publish_health(sys.argv[2],status)
        state=status["state"]+("; logging paused" if status.get("logging_paused") else "")
        if state!=last:
            print("IPS history: "+state,flush=True)
            last=state
        if status.get("oversized",0) or status.get("invalid",0):
            print("IPS history: skipped oversized=%d invalid=%d" % (status.get("oversized",0),status.get("invalid",0)),flush=True)
        if status.get("reclaimed_bytes"):
            print("IPS history: reclaimed committed log bytes=%d" % status["reclaimed_bytes"],flush=True)
        if status.get("terminal_tail_bytes"):
            print("IPS history: quarantined terminal tail bytes=%d" % status["terminal_tail_bytes"],flush=True)
        if os.environ.get("HACZE_SCUTELIS_HEARTBEAT"):
            Path(os.environ["HACZE_SCUTELIS_HEARTBEAT"]).write_text("alive")
        time.sleep(2)
if __name__=="__main__": main()
