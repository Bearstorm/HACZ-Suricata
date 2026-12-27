import hashlib
import json
import runpy
import tempfile
from pathlib import Path
m = runpy.run_path(str(Path(__file__).with_name("rule-status-v013.py")))
with tempfile.TemporaryDirectory() as d:
    root = Path(d)
    s = m["RuleStatus"]()
    assert s.read(root)["rule_report_status"] == "missing"
    rules = root / "suricata.rules"
    rules.write_text("test rules")
    report = {"schema": 1, "measured_at": "2026-12-26T08:00:00+00:00",
              "combined": {"sha256": hashlib.sha256(rules.read_bytes()).hexdigest(),
                           "rule_bytes": rules.stat().st_size, "unique_rule_ids": 2,
                           "duplicate_rule_ids": 0},
              "sources": {"et/open": {"active_rules": 2}}}
    report.update(download_diagnostics_seconds=12.5, update_child_cpu_seconds=3.0, update_child_peak_rss_kib=8192)
    p = root / "rule-diagnostics.json"
    p.write_text(json.dumps(report))
    state = s.read(root)
    assert state["rule_report_status"] == "ok"
    assert state["et_open_rules"] == 2 and state["et_pro_rules"] is None
    assert state["rule_bytes"] == rules.stat().st_size
    assert state["download_diagnostics_seconds"] == 12.5
    assert state["update_child_cpu_seconds"] == 3.0
    assert state["update_child_peak_rss_kib"] == 8192
    assert len(m["NAMES"]) == 13
    rules.write_text("new rules!")
    state = s.read(root)
    assert state["rule_report_status"] == "mismatch" and state["et_open_rules"] is None
    assert state["download_diagnostics_seconds"] is None
    p.write_text("invalid json")
    assert s.read(root)["rule_report_status"] == "invalid"
print("HACZE_SCUTELIS_RULE_STATUS_TEST_PASSED")
