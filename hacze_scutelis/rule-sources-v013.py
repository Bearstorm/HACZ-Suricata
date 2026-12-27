"""HACZE SCUTELIS rule source selection. Copyright (c) 2026 Bearstorm."""
import json
import re
import subprocess
import tempfile
import sys
import runpy
import time
import resource
from datetime import datetime, timezone
from pathlib import Path

EXTRA = {"oisf/trafficid", "abuse.ch/sslbl-blacklist", "abuse.ch/feodotracker"}

def options(raw):
    if not isinstance(raw, dict):
        raise ValueError("Invalid app options")
    feed = raw.get("rule_feed", "et/open")
    extra = raw.get("additional_sources", [])
    interval = raw.get("update_interval_hours", 24)
    key = raw.get("et_pro_key", "")
    if feed not in ("et/open", "et/pro"):
        raise ValueError("Invalid primary feed")
    if not isinstance(extra, list) or any(not isinstance(x, str) or x not in EXTRA for x in extra):
        raise ValueError("Invalid additional sources")
    if type(interval) is not int or not 6 <= interval <= 24:
        raise ValueError("Invalid update interval")
    if feed == "et/pro" and (not isinstance(key, str) or not re.fullmatch(r"[A-Za-z0-9._~-]{1,256}", key)):
        raise ValueError("ET Pro subscription key missing or invalid format")
    return [feed, *dict.fromkeys(extra)], interval, key if feed == "et/pro" else ""

def load(path):
    settings = runpy.run_path(str(Path(__file__).with_name("feed-settings-v013.py")))
    return options(settings["effective"](path))

def invoke(args, secret=None):
    # Never relay upstream output: URLs and errors can contain credentials.
    stage = next((x for x in ("update-sources", "enable-source", "disable-source", "--offline") if x in args), "download")
    source = next((x for x in args if x in EXTRA or x in ("et/open", "et/pro")), "combined")
    try:
        subprocess.run(args, input=(secret + "\n") if secret else "", text=True,
                       stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                       check=True, timeout=600)
    except subprocess.CalledProcessError as exc:
        print(f"HACZE SCUTELIS RULE STEP FAILED: {stage} source={source} exit={exc.returncode}", file=sys.stderr, flush=True)
        raise
    except subprocess.TimeoutExpired:
        print(f"HACZE SCUTELIS RULE STEP TIMEOUT: {stage} source={source}", file=sys.stderr, flush=True)
        raise

def download(selected, key, output, workspace, runner=invoke):
    # Fresh state prevents stale credentials, enabled sources and cached fallback.
    with tempfile.TemporaryDirectory(prefix="feeds-", dir=workspace) as tmp:
        cmd = ["suricata-update", "--data-dir", tmp]
        runner(cmd + ["update-sources"])
        for name in selected:
            runner(cmd + ["enable-source", name], key if name == "et/pro" else None)
        for attempt in range(3):
            try:
                runner(cmd + ["--output", str(output), "--no-test"])
                break
            except (subprocess.CalledProcessError, subprocess.TimeoutExpired):
                if attempt == 2:
                    raise
                print("HACZE SCUTELIS RULE DOWNLOAD RETRY", attempt+1, file=sys.stderr, flush=True)
                time.sleep(10*(attempt+1))
        if not (Path(output) / "suricata.rules").is_file() or not (Path(output) / "suricata.rules").stat().st_size:
            raise RuntimeError("Empty ruleset")

def diagnostic_download(selected, key, output, workspace, runner=invoke):
    """Download together once, then measure each source from the same cache."""
    diagnostics = runpy.run_path(str(Path(__file__).with_name("rule-diagnostics-v013.py")))
    output = Path(output)
    started = time.monotonic()
    cpu_start = resource.getrusage(resource.RUSAGE_CHILDREN)
    with tempfile.TemporaryDirectory(prefix="inventory-", dir=workspace) as tmp:
        root = Path(tmp)
        cmd = ["suricata-update", "--data-dir", tmp]
        runner(cmd + ["update-sources"])
        for name in selected:
            runner(cmd + ["enable-source", name], key if name == "et/pro" else None)
        for attempt in range(3):
            try:
                runner(cmd + ["--output", str(output), "--no-test"])
                break
            except (subprocess.CalledProcessError, subprocess.TimeoutExpired):
                if attempt == 2:
                    raise
                print("HACZE SCUTELIS RULE DOWNLOAD RETRY", attempt+1, file=sys.stderr, flush=True)
                time.sleep(10*(attempt+1))
        combined, _ = diagnostics["inventory"](output / "suricata.rules")
        if not combined["active_rules"]:
            raise RuntimeError("Empty ruleset")
        paths = {}
        for index, name in enumerate(selected):
            for other in selected:
                if other != name:
                    runner(cmd + ["disable-source", other])
            target = root / ("source-" + str(index))
            target.mkdir()
            runner(cmd + ["--offline", "--output", str(target), "--no-test"])
            paths[name] = target / "suricata.rules"
            for other in selected:
                if other != name:
                    runner(cmd + ["enable-source", other], key if other == "et/pro" else None)
        sources = diagnostics["compare_sources"](paths)
        cpu_end = resource.getrusage(resource.RUSAGE_CHILDREN)
        report = {"schema": 1,
                  "download_diagnostics_seconds": round(time.monotonic()-started, 3),
                  "update_child_cpu_seconds": round(cpu_end.ru_utime+cpu_end.ru_stime-cpu_start.ru_utime-cpu_start.ru_stime, 3),
                  "update_child_peak_rss_kib": cpu_end.ru_maxrss, "measured_at": datetime.now(timezone.utc).isoformat(),
                  "sources": sources, "combined": combined,
                  "count_basis": "offline_standalone_enabled_output"}
        (output / "rule-diagnostics.json").write_text(json.dumps(report), encoding="utf-8")
    return report

def main():
    try:
        selected, interval, key = load("/data/options.json")
        if sys.argv[1] == "interval":
            print(interval * 3600)
        elif sys.argv[1] == "download":
            diagnostic_download(selected, key, Path(sys.argv[2]), "/data/update")
            print("HACZE SCUTELIS RULE SOURCE DOWNLOAD PASSED")
        else:
            raise ValueError("Unknown operation")
    except Exception as exc:
        print(f"HACZE SCUTELIS RULE SOURCE ERROR: {type(exc).__name__}; check configuration or provider availability", file=sys.stderr)
        return 1
    return 0

if __name__ == "__main__":
    sys.exit(main())
