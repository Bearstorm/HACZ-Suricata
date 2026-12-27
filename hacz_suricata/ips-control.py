"""Experimental in-process action boundary. No HTTP routes or production activation."""
import threading

class Control:
    def __init__(self, controller, *, enabled=False, launch=None, deactivate=None, approve=None, storage_ok=None):
        self._controller=controller
        self._enabled=enabled is True
        self._launch=launch
        self._deactivate=deactivate
        self._approve=approve
        self._storage_ok=storage_ok
        self._storage_fault=False
        self._lock=threading.RLock()

    def status(self):
        with self._lock:
            return {"process":self._controller.status(),
                    "recovery_required":self._controller.recovery_required(),
                    "controls_enabled":self._enabled,
                    "deactivation_available":self._enabled and self._deactivate is not None,
                    "activation_available":self._enabled and self._launch is not None}

    def storage_check(self):
        """Report pressure without stopping the inline forwarding engine."""
        with self._lock:
            if self._storage_ok is None:
                return True
            try:
                healthy=self._storage_ok() is True
            except (OSError,ValueError,RuntimeError):
                healthy=False
            if healthy==self._storage_fault:
                print("IPS storage: "+("recovered" if healthy else "pressure; operator action required"),flush=True)
            self._storage_fault=not healthy
            return healthy

    def apply_approvals(self, approvals):
        """Trusted caller only; serialized with all other engine actions."""
        with self._lock:
            if not self._enabled or self._approve is None:
                raise PermissionError("Policy changes disabled")
            if self._controller.status()["state"]!="running" or self._controller.recovery_required():
                raise RuntimeError("No healthy owned engine")
            if not self.storage_check():
                raise RuntimeError("Storage prerequisite failed")
            return self._approve(approvals)

    def shutdown(self):
        """Stop only the engine owned by this controller."""
        with self._lock:
            return self._controller.stop()

    def execute(self, action):
        """Accept only named actions, never caller-supplied commands or paths."""
        with self._lock:
            if not isinstance(action,str) or action not in ("start","stop","deactivate","acknowledge"):
                raise ValueError("Unknown action")
            if not self._enabled:
                raise PermissionError("Experimental controls disabled")
            state=self._controller.status()["state"]
            if action=="start":
                if self._launch is None or state=="running" or self._controller.recovery_required():
                    raise RuntimeError("Start unavailable")
                if not self.storage_check():
                    raise RuntimeError("Storage prerequisite failed")
                self._launch()
            elif action=="stop":
                if state!="running":
                    raise RuntimeError("No owned engine running")
                self._controller.stop()
            elif action=="deactivate":
                if state!="running" or self._deactivate is None:
                    raise RuntimeError("Deactivation unavailable")
                self._deactivate()
            else:
                if state=="running":
                    raise RuntimeError("Engine still running")
                self._controller.acknowledge_recovery()
            return self.status()
