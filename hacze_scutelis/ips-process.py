"""Process lifecycle for isolated IPS integration tests; not a production entrypoint."""
import subprocess
import threading
import runpy
import os
import tempfile
from pathlib import Path
Ownership=runpy.run_path(str(Path(__file__).with_name("ips-owner.py")))["Ownership"]
validation=runpy.run_path(str(Path(__file__).with_name("ips-start-validation.py")))

class ProcessController:
    def __init__(self, spawn=subprocess.Popen, *, lock_path=None):
        self._spawn=spawn
        self._process=None
        self._unexpected_exit=None
        self._stop_requested=False
        self._owner=Ownership(lock_path) if lock_path is not None else None
        self._lock=threading.RLock()
        self._journal=Path(str(lock_path)+".state") if lock_path is not None else None

    def _read_journal(self):
        if self._journal is None:
            return "clean"
        try:
            return self._journal.read_text().strip()
        except FileNotFoundError:
            return "clean"
        except (OSError, UnicodeError):
            return "unknown"

    def _write_journal(self, state):
        if self._journal is None:
            return
        fd,name=tempfile.mkstemp(prefix=".ips-state-",dir=self._journal.parent)
        try:
            with os.fdopen(fd,"w") as stream:
                stream.write(state+"\n")
                stream.flush()
                os.fsync(stream.fileno())
            os.replace(name,self._journal)
            dirfd=os.open(self._journal.parent,os.O_RDONLY|os.O_DIRECTORY)
            try:
                os.fsync(dirfd)
            finally:
                os.close(dirfd)
        finally:
            if os.path.exists(name):
                os.unlink(name)

    def status(self):
        with self._lock:
            if self._process is None:
                return {"state":"stopped","exit_code":None}
            code=self._process.poll()
            if code is not None:
                if not self._stop_requested:
                    self._unexpected_exit=code
                if self._owner is not None and self._owner.fd is not None:
                    if self._stop_requested:
                        self._write_journal("clean")
                    self._owner.release()
            return {"state":"running" if code is None else "exited","exit_code":code}

    def start(self, argv, *, validated=False, prepare=None):
        with self._lock:
            if validated is not True and prepare is None:
                raise ValueError("Validation required")
            if self.status()["state"]=="running":
                raise RuntimeError("Process already running")
            if self._unexpected_exit is not None:
                raise RuntimeError("Unexpected engine exit requires explicit recovery acknowledgement")
            if not isinstance(argv,(tuple,list)) or not argv or not all(isinstance(a,str) and a for a in argv):
                raise ValueError("Invalid argument vector")
            kwargs={"shell":False,"stdin":subprocess.DEVNULL}
            if self._owner is not None:
                self._owner.acquire()
                kwargs["pass_fds"]=(self._owner.fd,)
            try:
                if self._read_journal()!="clean":
                    raise RuntimeError("Previous engine session requires recovery acknowledgement")
                if prepare is not None:
                    prepare()
                self._write_journal("active")
                self._process=self._spawn(list(argv),**kwargs)
                self._stop_requested=False
            except BaseException:
                if self._owner is not None:
                    self._owner.release()
                raise
            return self.status()

    def start_candidate(self, config, rules, directory, *, runner=subprocess.run, prefix=(), build_candidate=None):
        """Experimental launch path: validate under ownership, then launch fixed arguments."""
        if self._owner is None:
            raise RuntimeError("Ownership required")
        config=Path(config).resolve()
        rules=Path(rules).resolve()
        directory=Path(directory).resolve()
        if config.parent!=directory or rules.parent!=directory:
            raise ValueError("Isolated candidate directory required")
        def prepare():
            if build_candidate is not None:
                build_candidate()
            if not directory.is_dir() or config.resolve(strict=True)!=config or rules.resolve(strict=True)!=rules:
                raise ValueError("Invalid candidate paths")
            import yaml
            before=(validation["digest"](config),validation["digest"](rules))
            settings=yaml.safe_load(config.read_text())
            if not isinstance(settings,dict) or settings.get("default-rule-path")!=str(directory) or settings.get("rule-files")!=[rules.name] or "include" in settings:
                raise ValueError("Configuration must reference only the validated candidate rules")
            def configured_validation(argv,**kwargs):
                # Validate the same configured rule set used at runtime.
                idx=argv.index("-S")
                return runner(argv[:idx]+argv[idx+2:],**kwargs)
            receipt=validation["validate"](config,rules,configured_validation)
            if (receipt["config_sha256"],receipt["rules_sha256"])!=before:
                raise RuntimeError("Candidate changed during preparation")
            if not validation["matches"](config,rules,receipt):
                raise RuntimeError("Candidate changed before launch")
        argv=[*prefix,"suricata","--af-packet","-c",str(config),"-l",str(directory)]
        return self.start(argv,prepare=prepare)

    def recovery_required(self):
        with self._lock:
            self.status()
            return self._unexpected_exit is not None or (self.status()["state"]!="running" and self._read_journal()!="clean")

    def acknowledge_recovery(self):
        """Clear an observed failure only; never start an engine."""
        with self._lock:
            if self.status()["state"]=="running":
                raise RuntimeError("Cannot acknowledge while engine is running")
            if self._owner is not None:
                self._owner.acquire()
            try:
                if self._unexpected_exit is None and self._read_journal()=="clean":
                    return False
                self._write_journal("clean")
            finally:
                if self._owner is not None:
                    self._owner.release()
            self._unexpected_exit=None
            self._stop_requested=True
            return True

    def stop(self, timeout=5):
        with self._lock:
            if self.status()["state"]!="running":
                return self.status()
            self._stop_requested=True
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
