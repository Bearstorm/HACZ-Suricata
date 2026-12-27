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

def apply_reviewed(source, approvals, config, candidate, socket, reloader=None, *, exceptions=None):
    candidate=Path(candidate)
    reloader=reloader or reload
    with candidate.with_name(candidate.name+".lock").open("a") as lock:
        fcntl.flock(lock,fcntl.LOCK_EX)
        if not candidate.is_file():
            raise ValueError("Existing active rule file required")
        previous=candidate.read_bytes()
        _, stale = stage(source, approvals, config, candidate, **({"exceptions":exceptions} if exceptions is not None else {}))
        try:
            reloader(socket)
        except Exception as error:
            with tempfile.NamedTemporaryFile(dir=candidate.parent,delete=False) as tmp:
                tmp.write(previous)
                tmp.flush()
                os.fsync(tmp.fileno())
                backup=tmp.name
            os.replace(backup,candidate)
            try:
                reloader(socket)
            except Exception as rollback_error:
                raise RuntimeError("Rollback reload not confirmed; active policy unknown") from rollback_error
            raise RuntimeError("Policy update failed; previous policy reloaded") from error
        return stale

def deactivate(source, config, candidate, socket, reloader=None):
    apply_reviewed(source, {}, config, candidate, socket, reloader)
    return "alert_rules_reloaded"

if __name__=="__main__":
    import sys
    if len(sys.argv)!=5: raise SystemExit("source config candidate socket required")
    print(deactivate(*sys.argv[1:]))
