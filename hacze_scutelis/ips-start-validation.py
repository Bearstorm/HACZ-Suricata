"""Offline validation of a candidate configuration and rules, no launch."""
import hashlib
import subprocess
from pathlib import Path
import tempfile

def digest(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()

def validate(config, rules, runner=subprocess.run):
    config, rules = Path(config).resolve(strict=True), Path(rules).resolve(strict=True)
    if not config.is_file() or not rules.is_file() or config == rules:
        raise ValueError("Distinct regular candidate files required")
    before = (digest(config), digest(rules))
    with tempfile.TemporaryDirectory(prefix="hacze-scutelis-validate-") as logs:
        runner(["suricata","-T","-c",str(config),"-S",str(rules),"-l",logs],
               check=True,timeout=180)
    if before != (digest(config), digest(rules)):
        raise RuntimeError("Candidate changed during validation")
    return {"config_sha256":before[0],"rules_sha256":before[1]}

def matches(config, rules, receipt):
    return receipt == {"config_sha256":digest(config),"rules_sha256":digest(rules)}
