"""Passive capture lifecycle. No forwarding, firewall or interface changes."""
import json
import os
import runpy
import signal
import subprocess
import time
from pathlib import Path

ROOT = Path("/data")
HERE = Path(__file__).parent
check = runpy.run_path(str(HERE / "live-preflight-v013.py"))["check"]
Selection = runpy.run_path(str(HERE / "interface-selection-v013.py"))["Selection"]
storage = runpy.run_path(str(HERE / "storage-guard-v011.py"))["storage_status"]
Ownership = runpy.run_path("/opt/hacze_scutelis/ips/ips-owner.py")["Ownership"]

def write_status(active, reason, interface=None):
    path = ROOT / "status/capture.json"
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(".tmp")
    tmp.write_text(json.dumps(dict(live_capture=active, mode="ids" if active else "diagnostic",
                                   capture_reason=reason, active_interface=interface, timestamp=time.time())))
    os.replace(tmp, path)

def stop(process):
    if process is not None and process.poll() is None:
        process.terminate()
        try:
            process.wait(timeout=15)
        except subprocess.TimeoutExpired:
            process.kill()
            process.wait()

def command(interface):
    return ["suricata", "-c", "/etc/suricata/suricata.yaml",
            "-S", str(ROOT / "rules/suricata.rules"), "-l", str(ROOT / "logs"),
            "--set", "unix-command.enabled=yes",
            "--set", "unix-command.filename=/run/scutelis-capture.sock",
            "--af-packet=" + interface, "--set", "af-packet.0.copy-mode=none",
            "--set", "af-packet.0.use-mmap=yes", "--set", "af-packet.0.tpacket-v3=yes",
            "--set", "af-packet.1.use-mmap=yes", "--set", "af-packet.1.tpacket-v3=yes"]

def main():
    process = None
    owner = Ownership(ROOT / "status/capture-owner.lock")
    active_interface = None
    rule_version = None
    retry_at = 0
    running = True
    def shutdown(*_):
        nonlocal running
        running = False
    signal.signal(signal.SIGTERM, shutdown)
    signal.signal(signal.SIGINT, shutdown)
    try:
        while running:
            reason = "invalid_options"
            interface = None
            try:
                opts = json.loads((ROOT / "options.json").read_text())
                # Supervisor authorizes capture; local selection chooses the interface.
                selected = Selection(ROOT / "status/interface-selection", opts.get("capture_interface", "auto")).read()
                net = check(dict(opts, capture_interface=selected))
                interface = net["selected"]
                reason = net["reason"]
                if net["ready"] and not storage(ROOT)["storage_ok"]:
                    reason = "storage_limit"
                elif net["ready"] and not (ROOT / "last_selftest").is_file():
                    reason = "selftest_required"
                elif net["ready"]:
                    rules = ROOT / "rules/suricata.rules"
                    st = rules.stat() if rules.is_file() else None
                    if not st or not st.st_size:
                        reason = "missing_rules"
                    else:
                        version = (st.st_ino, st.st_mtime_ns, st.st_size)
                        reason = "ready"
            except (OSError, ValueError, TypeError, KeyError, AttributeError):
                reason = "preflight_error"
            if process is not None and process.poll() is not None:
                owner.release()
                process = None
                retry_at = time.monotonic() + 60
            if reason != "ready" or interface != active_interface or (process is not None and version != rule_version):
                stop(process)
                owner.release()
                process = None
            if reason == "ready" and process is None and time.monotonic() >= retry_at:
                try:
                    owner.acquire()
                    process = subprocess.Popen(command(interface),pass_fds=(owner.fd,))
                    active_interface = interface
                    rule_version = version
                except (OSError,RuntimeError):
                    owner.release()
                    retry_at = time.monotonic() + 60
            active = process is not None and process.poll() is None
            write_status(active, "process_running" if active else ("retry_wait" if reason == "ready" else reason),
                         active_interface if active else None)
            if os.environ.get("HACZE_SCUTELIS_HEARTBEAT"):
                Path(os.environ["HACZE_SCUTELIS_HEARTBEAT"]).write_text("alive")
            time.sleep(2)
    finally:
        stop(process)
        owner.release()
        write_status(False, "stopped")

if __name__ == "__main__":
    main()
