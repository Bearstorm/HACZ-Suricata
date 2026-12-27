"""HACZE SCUTELIS rule source selection. Copyright (c) 2026 Bearstorm."""
import json
import re
import subprocess
import tempfile
import sys
import time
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
    p = Path(path)
    return options(json.loads(p.read_text()) if p.exists() else {})

def invoke(args, secret=None):
    # Never relay upstream output: URLs and errors can contain credentials.
    subprocess.run(args, input=(secret + "\n") if secret else "", text=True,
                   stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                   check=True, timeout=600)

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

def main():
    try:
        selected, interval, key = load("/data/options.json")
        if sys.argv[1] == "interval":
            print(interval * 3600)
        elif sys.argv[1] == "download":
            download(selected, key, Path(sys.argv[2]), "/data/update")
            print("HACZE SCUTELIS RULE SOURCE DOWNLOAD PASSED")
        else:
            raise ValueError("Unknown operation")
    except Exception:
        print("HACZE SCUTELIS RULE SOURCE ERROR: check configuration or provider availability", file=sys.stderr)
        return 1
    return 0

if __name__ == "__main__":
    sys.exit(main())
