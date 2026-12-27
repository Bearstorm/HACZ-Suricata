"""Experimental in-process action boundary. No HTTP routes or production activation."""
import threading
import secrets

class Control:
    def __init__(self, controller, *, enabled=False, launch=None, deactivate=None, approve=None, approve_exceptions=None, storage_ok=None, readiness=None, saved_status=None):
        self._controller=controller
        self._enabled=enabled is True
        self._launch=launch
        self._deactivate=deactivate
        self._approve=approve
        self._approve_exceptions=approve_exceptions
        self._exceptions=[]
        self._storage_ok=storage_ok
        self._storage_fault=False
        self._readiness=readiness
        self._saved_status=saved_status
        self._policy_known=False
        self._outcome="idle"
        self._approved={}
        self._revision=secrets.token_hex(16)

        self._lock=threading.RLock()

    def status(self):
        with self._lock:
            process=self._controller.status()
            running=process["state"]=="running"
            ready={"ready":True,"reason":"ready"}
            if self._readiness is not None and not running and self._enabled:
                try:
                    ready=self._readiness()
                except (OSError,ValueError,RuntimeError,TypeError,KeyError):
                    ready={"ready":False,"reason":"preflight_error"}
            return {"process":process,
                    "policy_state":("blocking" if self._approved else "detection") if running and self._policy_known else ("unknown" if running else "stopped"),
                    "last_save":self._saved_status() if self._saved_status else "unknown",
                    "policy_outcome":self._outcome,
                    "policy_revision":self._revision,
                    "approved_rules":dict(self._approved) if running and self._policy_known else None,
                    "active_exceptions":[dict(row) for row in self._exceptions] if running and self._policy_known else None,
                    "readiness_reason":ready.get("reason","unknown"),
                    "storage_pressure":self._storage_fault,
                    "policy_known":running and self._policy_known,
                    "recovery_required":self._controller.recovery_required(),
                    "controls_enabled":self._enabled,
                    "deactivation_available":self._enabled and self._deactivate is not None,
                    "activation_available":self._enabled and self._launch is not None and not running and not self._controller.recovery_required() and ready.get("ready") is True}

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

    def _failed_update(self,error):
        self._outcome=getattr(error,"policy_outcome","unknown")
        if self._outcome not in ("validation_failed","rolled_back"):
            self._policy_known=False

    def apply_approvals(self, approvals, *, expected_revision=None, exceptions=None):
        """Trusted caller only; serialized with all other engine actions."""
        with self._lock:
            if not self._enabled or self._approve is None:
                raise PermissionError("Policy changes disabled")
            if self._controller.status()["state"]!="running" or self._controller.recovery_required():
                raise RuntimeError("No healthy owned engine")
            if expected_revision is not None and (expected_revision!=self._revision or not self._policy_known):
                raise RuntimeError("Policy changed; reload and review again")
            if not self.storage_check():
                raise RuntimeError("Storage prerequisite failed")
            desired=self._exceptions if exceptions is None else exceptions
            if exceptions is not None and (expected_revision is None or not self._policy_known):
                raise RuntimeError("Explicit current revision required for exceptions")
            if not isinstance(desired,list) or any(not isinstance(row,dict) for row in desired):
                raise ValueError("Invalid exception list")
            if any(row.get("kind")=="bypass_ip" for row in desired):
                if not approvals or approvals!=self._approved or expected_revision is None:
                    raise ValueError("Remove host exemptions before changing approvals")
            for row in desired:
                if row.get("kind")=="bypass_ip":
                    if row.get("fingerprint") is not None:
                        raise ValueError("Unexpected host fingerprint")
                elif (type(row.get("sid")) is not int or row["sid"] not in approvals
                      or row.get("fingerprint")!=approvals[row["sid"]]):
                    raise ValueError("Scoped exceptions require matching approved rules")
            # Reject malformed or duplicate scoped records before changing revision.
            if desired:
                import runpy
                from pathlib import Path
                validate=runpy.run_path(str(Path(__file__).with_name("ips-rule-policy.py")))["validate_exceptions"]
                if any(set(row)!={"kind","ip","sid","reason","fingerprint"} for row in desired):
                    raise ValueError("Invalid reviewed exception fields")
                normalized=validate([{k:v for k,v in row.items() if k!="fingerprint"} for row in desired])
                desired=[dict(row,fingerprint=original["fingerprint"]) for row,original in zip(normalized,desired)]
            else:
                desired=[]
            if (desired or exceptions is not None) and self._approve_exceptions is None:
                raise PermissionError("Exception changes disabled")
            self._revision=secrets.token_hex(16)
            try:
                stale=self._approve_exceptions(approvals,exceptions=desired) if desired or exceptions is not None else self._approve(approvals)
            except Exception as error:
                self._failed_update(error)
                raise
            self._outcome="applied"
            self._approved={sid:fp for sid,fp in approvals.items() if sid not in (stale or [])}
            self._exceptions=desired
            self._policy_known=True
            return stale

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
                self._revision=secrets.token_hex(16)
                self._policy_known=False
                self._outcome="start_failed"
                self._launch()
                self._outcome="started"
                self._approved={}
                self._exceptions=[]
                self._policy_known=True
            elif action=="stop":
                if state!="running":
                    raise RuntimeError("No owned engine running")
                self._controller.stop()
                self._revision=secrets.token_hex(16)
                self._policy_known=False
            elif action=="deactivate":
                if state!="running" or self._deactivate is None:
                    raise RuntimeError("Deactivation unavailable")
                self._revision=secrets.token_hex(16)
                try:
                    self._deactivate()
                except Exception as error:
                    self._failed_update(error)
                    raise
                self._outcome="deactivated"
                self._approved={}
                self._exceptions=[]
                self._policy_known=True
            else:
                if state=="running":
                    raise RuntimeError("Engine still running")
                self._controller.acknowledge_recovery()
            return self.status()
