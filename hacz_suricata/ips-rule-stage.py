"""Offline candidate staging only; never reloads a running engine."""
import os
import runpy
import subprocess
import tempfile
from pathlib import Path

policy = runpy.run_path(str(Path(__file__).with_name("ips-rule-policy.py")))
render_reviewed = policy["render_reviewed"]

def stage(source, approved, config, destination, validator=None, *, exceptions=None):
    source, config, destination = map(Path, (source, config, destination))
    if source.resolve() == destination.resolve():
        raise ValueError("Source and candidate must differ")
    content, stale = (render_reviewed(source.read_text(), approved) if exceptions is None else
                      policy["render_exception_policy"](source.read_text(), approved, exceptions))
    destination.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(dir=destination.parent) as tmp:
        candidate = Path(tmp)/"candidate.rules"
        candidate.write_text(content)
        if validator is None:
            subprocess.run(["suricata","-T","--init-errors-fatal","-c",str(config.resolve()),"-S",str(candidate),"-l",tmp],check=True,timeout=180)
        else:
            validator(candidate)
        with candidate.open("rb") as handle:
            os.fsync(handle.fileno())
        os.replace(candidate,destination)
    return destination, stale
