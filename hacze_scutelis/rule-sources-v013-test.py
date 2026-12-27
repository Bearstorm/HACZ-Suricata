import json
import runpy
import tempfile
from pathlib import Path

m = runpy.run_path(str(Path(__file__).with_name("rule-sources-v013.py")))
with tempfile.TemporaryDirectory() as d:
    root = Path(d)
    out = root / "out"
    out.mkdir()
    enabled = {}
    online_updates = []
    offline_updates = []
    fixtures = {"et/open": [1, 2], "oisf/trafficid": [2, 3]}
    def fake(args, secret=None):
        state = args[args.index("--data-dir") + 1]
        if "update-sources" in args:
            enabled[state] = []
        elif "enable-source" in args:
            enabled[state].append(args[-1])
        elif "disable-source" in args:
            enabled[state].remove(args[-1])
        elif "--output" in args:
            (offline_updates if "--offline" in args else online_updates).append(tuple(enabled[state]))
            ids = sorted({sid for name in enabled[state] for sid in fixtures[name]})
            target = Path(args[args.index("--output") + 1]) / "suricata.rules"
            target.write_text("".join(f"alert tcp any any -> any any (sid:{sid}; rev:1;)\n" for sid in ids))
    report = m["diagnostic_download"](["et/open", "oisf/trafficid"], "", out, root, fake)
    assert len(online_updates) == 1
    assert len(offline_updates) == 2
    assert all(len(s) == 1 for s in offline_updates)
    assert report["sources"]["et/open"]["active_rules"] == 2
    assert report["sources"]["oisf/trafficid"]["overlap_with_previous_sources"] == 1
    assert report["combined"]["active_rules"] == 3
    assert json.loads((out / "rule-diagnostics.json").read_text()) == report
    assert not list(root.glob("inventory-*"))
    assert not list(root.glob("feeds-*"))
    previous = (out / "rule-diagnostics.json").read_bytes()
    def fail(args, secret=None):
        if "enable-source" in args and args[-1] == "oisf/trafficid":
            raise RuntimeError("unavailable")
        fake(args, secret)
    try:
        m["diagnostic_download"](["et/open", "oisf/trafficid"], "", out, root, fail)
    except RuntimeError:
        pass
    else:
        raise AssertionError("failed source accepted")
    assert (out / "rule-diagnostics.json").read_bytes() == previous
    assert not list(root.glob("inventory-*"))
    assert not list(root.glob("feeds-*"))
print("HACZE_SCUTELIS_RULE_SOURCE_DIAGNOSTICS_TEST_PASSED")
