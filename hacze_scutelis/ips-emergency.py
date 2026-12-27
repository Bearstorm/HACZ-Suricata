"""Emergency rule deactivation for a running inline engine, not a physical bypass."""
import json
import os
import tempfile
import fcntl
import runpy
import subprocess
from pathlib import Path
stage=runpy.run_path(str(Path(__file__).with_name("ips-rule-stage.py")))["stage"]

def reload(socket):
    response=subprocess.check_output(["suricatasc","-c","reload-rules",str(socket)],text=True,timeout=180)
    if json.loads(response).get("return")!="OK":
        raise RuntimeError("Reload not confirmed")

class PolicyError(RuntimeError):
    def __init__(self, outcome, message):
        super().__init__(message)
        self.policy_outcome=outcome

def sync_directory(path):
    fd=os.open(path,os.O_DIRECTORY|os.O_RDONLY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)

def apply_reviewed(source, approvals, config, candidate, socket, reloader=None, *, exceptions=None):
    candidate=Path(candidate)
    reloader=reloader or reload
    lock_path=candidate.with_name(candidate.name+".lock")
    with os.fdopen(os.open(lock_path,os.O_CREAT|os.O_NOFOLLOW|os.O_WRONLY|os.O_NONBLOCK,0o600),"w") as lock:
        fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
        if candidate.is_symlink() or not candidate.is_file():
            raise ValueError("Existing active rule file required")
        with tempfile.TemporaryDirectory(dir=candidate.parent) as tmp:
            pending=Path(tmp)/"pending.rules"
            backup=Path(tmp)/"previous.rules"
            try:
                if Path(source).is_symlink() or not Path(source).is_file() or os.path.samefile(source,candidate):
                    raise ValueError("Unsafe snapshot")
                _,stale=stage(source,approvals,config,pending,exceptions=exceptions)
                if stale:
                    raise ValueError("Stale approval")
                # Reserve the original inode before publishing, even under disk pressure.
                os.link(candidate,backup)
                os.replace(pending,candidate)
            except (OSError,ValueError,TypeError,subprocess.SubprocessError) as error:
                raise PolicyError("validation_failed","Candidate rejected before reload") from error
            try:
                sync_directory(candidate.parent)
                reloader(socket)
            except Exception as error:
                try:
                    os.replace(backup,candidate)
                    sync_directory(candidate.parent)
                    reloader(socket)
                except Exception as rollback_error:
                    raise PolicyError("rollback_failed","Rollback reload not confirmed; active policy unknown") from rollback_error
                raise PolicyError("rolled_back","Policy update failed; previous policy reloaded") from error
            return []

def deactivate(source, config, candidate, socket, reloader=None):
    apply_reviewed(source, {}, config, candidate, socket, reloader)
    return "alert_rules_reloaded"

if __name__=="__main__":
    import sys
    if len(sys.argv)!=5: raise SystemExit("source config candidate socket required")
    print(deactivate(*sys.argv[1:]))
