"""Process lifecycle for isolated IPS integration tests; not a production entrypoint."""
import subprocess
import threading

class ProcessController:
    def __init__(self, spawn=subprocess.Popen):
        self._spawn=spawn
        self._process=None
        self._lock=threading.RLock()

    def status(self):
        with self._lock:
            if self._process is None:
                return {"state":"stopped","exit_code":None}
            code=self._process.poll()
            return {"state":"running" if code is None else "exited","exit_code":code}

    def start(self, argv, *, validated=False):
        with self._lock:
            if validated is not True:
                raise ValueError("Validation required")
            if self.status()["state"]=="running":
                raise RuntimeError("Process already running")
            if not isinstance(argv,(tuple,list)) or not argv or not all(isinstance(a,str) and a for a in argv):
                raise ValueError("Invalid argument vector")
            self._process=self._spawn(list(argv),shell=False,stdin=subprocess.DEVNULL)
            return self.status()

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
