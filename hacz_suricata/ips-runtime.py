"""Runtime coordination and read-only readiness for inline IPS."""
import json
import runpy
import subprocess
from pathlib import Path
HERE=Path(__file__).parent
check=runpy.run_path(str(HERE/"ips-preflight.py"))["check"]
inventory=runpy.run_path(str(HERE/"ips-inventory.py"))["inventory"]

def readiness(options, reader=None):
    if not isinstance(options, dict):
        return {"ready":False,"reason":"invalid_options","activation_available":False}
    if options.get("mode")!="ips":
        return {"ready":False,"reason":"ips_not_requested","activation_available":False}
    try:
        devices=(reader or inventory)()
        ready,reason=check(options,devices)
        return {"ready":False,"preflight_passed":ready,"reason":reason if not ready else "runtime_activation_not_implemented","activation_available":False}
    except (OSError,ValueError,TypeError,KeyError,RuntimeError,AttributeError,subprocess.SubprocessError):
        return {"ready":False,"reason":"inventory_failed","activation_available":False}

class Runtime:
    """Compose the existing validated launch, policy and process components.
    Construction never starts capture; authorization and shared ownership are
    required at the application boundary.
    """
    def __init__(self, process, options, reader, directory, source, base, *, storage_ok, selftest_ok, runner=subprocess.run, wait=None):
        self.saved_status="unknown"
        self.process=process
        self.options=options
        self.reader=reader
        self.directory=Path(directory)
        self.source=Path(source)
        self.base=Path(base)
        self.storage_ok=storage_ok
        self.selftest_ok=selftest_ok
        self.runner=runner
        self.wait=wait or runpy.run_path(str(HERE/"ips-engine-ready.py"))["wait_ready"]
        self.config=self.directory/"config.yaml"
        self.rules=self.directory/"active.rules"
        self.snapshot=self.directory/"source.rules"
        self.socket=self.directory/"command.sock"

    def activation_readiness(self):
        try:
            opts=self.options()
            if opts.get("mode")!="ips":
                return {"ready":False,"reason":"ips_not_requested"}
            ready,reason=check(opts,self.reader())
            if not ready:
                return {"ready":False,"reason":reason}
            if not self.storage_ok():
                return {"ready":False,"reason":"storage_limit"}
            if not self.selftest_ok():
                return {"ready":False,"reason":"selftest_required"}
            if not self.source.is_file() or self.source.stat().st_size==0:
                return {"ready":False,"reason":"missing_rules"}
            return {"ready":True,"reason":"ready"}
        except (OSError,ValueError,TypeError,KeyError,AttributeError,RuntimeError,subprocess.SubprocessError):
            return {"ready":False,"reason":"preflight_error"}

    def start(self):
        if self.process.status()["state"]=="running" or self.process.recovery_required():
            raise RuntimeError("Engine already active or recovery required")
        opts=self.options()
        ready,reason=check(opts,self.reader())
        if not ready:
            raise RuntimeError(reason)
        if not self.storage_ok() or not self.selftest_ok():
            raise RuntimeError("Storage or selftest prerequisite failed")
        import yaml
        build=runpy.run_path(str(HERE/"ips-full-config.py"))["build"]
        policy=runpy.run_path(str(HERE/"ips-rule-policy.py"))["render_reviewed"]
        def prepare_candidate():
            self.directory.mkdir(mode=0o700,parents=True,exist_ok=True)
            source=self.source.read_text()
            if not source.strip():
                raise ValueError("Empty rules")
            # Initial policy is alert-only; exact reviewed approvals are a later step.
            rules,_=policy(source,{})
            self.snapshot.write_text(source)
            self.config.write_text(build(yaml.safe_load(self.base.read_text()),opts["inline_a"],opts["inline_b"],self.directory.resolve(),self.rules.name))
            self.rules.write_text(rules)
            if self.socket.exists():
                if not self.socket.is_socket():
                    raise RuntimeError("Unsafe command socket")
                self.socket.unlink()
            ready,reason=check(self.options(),self.reader())
            if not ready or self.options()!=opts:
                raise RuntimeError("Configuration changed before launch")
        self.process.start_candidate(self.config,self.rules,self.directory,runner=self.runner,build_candidate=prepare_candidate)
        try:
            self.wait(self.process.status,self.socket)
        except Exception:
            self.process.stop()
            raise
        return self.process.status()

    def apply_approvals(self, approvals, *, exceptions=None):
        """Apply reviewed fingerprints only to the owned running engine."""
        if self.process.status()["state"]!="running":
            raise RuntimeError("No owned engine")
        apply=runpy.run_path(str(HERE/"ips-emergency.py"))["apply_reviewed"]
        policy=runpy.run_path(str(HERE/"ips-rule-policy.py"))
        # Save only the exact policy that was successfully loaded. Saved reviews
        # are informational until an administrator explicitly reapplies them.
        stale=apply(self.snapshot,approvals,self.config,self.rules,self.socket,exceptions=exceptions)
        try:
            policy["save_approval_draft"](self.directory.parent/"status/ips-approvals.json",
                self.snapshot.read_text(),{sid:fp for sid,fp in approvals.items() if sid not in stale})
        except (OSError,ValueError):
            self.saved_status="save_failed"
            print("IPS: active policy loaded, but saved approvals unavailable",flush=True)
        else:
            self.saved_status="saved"
        return stale

    def deactivate(self):
        if self.process.status()["state"]!="running":
            raise RuntimeError("No owned engine")
        emergency=runpy.run_path(str(HERE/"ips-emergency.py"))["deactivate"]
        result=emergency(self.snapshot,self.config,self.rules,self.socket)
        # Emergency deactivation remains available even under disk pressure.
        try:
            (self.directory.parent/"status/ips-approvals.json").unlink(missing_ok=True)
        except OSError:
            self.saved_status="clear_failed"
            print("IPS: blocking deactivated, but saved approvals could not be cleared",flush=True)
        else:
            self.saved_status="cleared"
        return result

def addon_control(root=Path("/data"), *, enabled=False, reader=None):
    """Use the same persistent ownership lock as passive IDS.
    No engine starts until the authorized control explicitly requests it.
    """
    root=Path(root)
    root.joinpath("status").mkdir(parents=True,exist_ok=True)
    Process=runpy.run_path(str(HERE/"ips-process.py"))["ProcessController"]
    Control=runpy.run_path(str(HERE/"ips-control.py"))["Control"]
    process=Process(lock_path=root/"status/capture-owner.lock")
    storage=runpy.run_path("/storage-guard-v011.py")["storage_status"]
    options=lambda:json.loads((root/"options.json").read_text())
    verified=runpy.run_path(str(HERE/"ips-inventory.py"))["verified_inventory"]
    runtime=Runtime(process,options,
                    reader or (lambda:verified(options())),root/"ips-runtime",root/"rules/suricata.rules",
                    Path("/etc/suricata/suricata.yaml"),
                    storage_ok=lambda:storage(root)["storage_ok"],
                    selftest_ok=lambda:(root/"last_selftest").is_file())
    return Control(process,enabled=enabled,launch=runtime.start,deactivate=runtime.deactivate,approve=runtime.apply_approvals,approve_exceptions=runtime.apply_approvals,storage_ok=runtime.storage_ok,readiness=runtime.activation_readiness,saved_status=lambda:runtime.saved_status)

if __name__=="__main__":
    try:
        options=json.loads(Path("/data/options.json").read_text())
    except (OSError,ValueError):
        options=None
    print(json.dumps(readiness(options)))
