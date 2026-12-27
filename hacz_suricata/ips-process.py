"""Process lifecycle for isolated IPS integration tests; not a production entrypoint."""
import subprocess
import threading
import runpy
from pathlib import Path
Ownership=runpy.run_path(str(Path(__file__).with_name("ips-owner.py")))["Ownership"]
validation=runpy.run_path(str(Path(__file__).with_name("ips-start-validation.py")))

class ProcessController:
    def __init__(self, spawn=subprocess.Popen, *, lock_path=None):
        self._spawn=spawn
        self._process=None
        self._owner=Ownership(lock_path) if lock_path is not None else None
        self._lock=threading.RLock()

    def status(self):
        with self._lock:
            if self._process is None:
                return {"state":"stopped","exit_code":None}
            code=self._process.poll()
            if code is not None and self._owner is not None:
                self._owner.release()
            return {"state":"running" if code is None else "exited","exit_code":code}

    def start(self, argv, *, validated=False, prepare=None):
        with self._lock:
            if validated is not True and prepare is None:
                raise ValueError("Validation required")
            if self.status()["state"]=="running":
                raise RuntimeError("Process already running")
            if not isinstance(argv,(tuple,list)) or not argv or not all(isinstance(a,str) and a for a in argv):
                raise ValueError("Invalid argument vector")
            kwargs={"shell":False,"stdin":subprocess.DEVNULL}
            if self._owner is not None:
                self._owner.acquire()
                kwargs["pass_fds"]=(self._owner.fd,)
            try:
                if prepare is not None:
                    prepare()
                self._process=self._spawn(list(argv),**kwargs)
            except BaseException:
                if self._owner is not None:
                    self._owner.release()
                raise
            return self.status()

    def start_candidate(self, config, rules, directory, *, runner=subprocess.run, prefix=()):
        """Experimental launch path: validate under ownership, then launch fixed arguments."""
        if self._owner is None:
            raise RuntimeError("Ownership required")
        config=Path(config).resolve(strict=True)
        rules=Path(rules).resolve(strict=True)
        directory=Path(directory).resolve(strict=True)
        if not directory.is_dir() or config.parent!=directory or rules.parent!=directory:
            raise ValueError("Isolated candidate directory required")
        def prepare():
            receipt=validation["validate"](config,rules,runner)
            if not validation["matches"](config,rules,receipt):
                raise RuntimeError("Candidate changed before launch")
        argv=[*prefix,"suricata","--af-packet","-c",str(config),"-S",str(rules),"-l",str(directory)]
        return self.start(argv,prepare=prepare)

    def stop(self, timeout=5):
        with self._lock:
            if self.status()["state"]!="running":
                return self.status()
            try:
                self._process.terminate()
            except ProcessLookupError:
                pass
            try:
                self._process.wait(timeout=timeout)
            except subprocess.TimeoutExpired:
                try:
                    self._process.kill()
                except ProcessLookupError:
                    pass
                self._process.wait(timeout=timeout)
            return self.status()
