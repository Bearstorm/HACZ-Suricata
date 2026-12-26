"""Publish only diagnostics matching the installed ruleset."""
import hashlib
import json
from pathlib import Path

SOURCES = {"et/open": "et_open", "et/pro": "et_pro",
           "oisf/trafficid": "trafficid", "abuse.ch/sslbl-blacklist": "sslbl",
           "abuse.ch/feodotracker": "feodo"}
FIELDS = ("active_rules", "unique_rule_ids", "duplicate_rule_ids",
          "unparsed_rules", "overlap_with_previous_sources", "additional_unique_ids")
NAMES = {"rule_report_status": "Stav diagnostiky pravidiel",
         "rule_report_time": "Cas diagnostiky pravidiel",
         "rule_bytes": "Velkost pravidiel",
         "unique_rule_ids": "Unikatne pravidla",
         "duplicate_rule_ids": "Duplicitne pravidla"}
NAMES.update({"download_diagnostics_seconds": "Trvanie stiahnutia a diagnostiky",
              "update_child_cpu_seconds": "CPU cas aktualizacie",
              "update_child_peak_rss_kib": "Max RSS procesu aktualizacie"})
for source, prefix in SOURCES.items():
    NAMES[prefix+"_rules"] = source+" pravidla"

class RuleStatus:
    def __init__(self):
        self.cache_key = None
        self.digest = None

    def read(self, root):
        root = Path(root)
        state = dict.fromkeys(NAMES)
        state["rule_report_status"] = "missing"
        try:
            rules = root / "suricata.rules"
            report = json.loads((root / "rule-diagnostics.json").read_text())
            with rules.open("rb") as f:
                import os
                st = os.fstat(f.fileno())
                key = (st.st_dev, st.st_ino, st.st_size, st.st_mtime_ns, st.st_ctime_ns)
                if self.cache_key != key:
                    digest = hashlib.sha256()
                    for block in iter(lambda: f.read(1024*1024), b""):
                        digest.update(block)
                    self.digest = digest.hexdigest()
                    self.cache_key = key
            combined = report["combined"]
            if report["schema"] != 1 or combined["sha256"] != self.digest:
                state["rule_report_status"] = "mismatch"
                return state
            state.update(rule_report_status="ok", rule_report_time=report["measured_at"],
                         rule_bytes=combined["rule_bytes"], unique_rule_ids=combined["unique_rule_ids"],
                         duplicate_rule_ids=combined["duplicate_rule_ids"])
            for metric in ("download_diagnostics_seconds", "update_child_cpu_seconds", "update_child_peak_rss_kib"):
                state[metric] = report.get(metric)
            for name, prefix in SOURCES.items():
                source = report["sources"].get(name)
                state[prefix+"_rules"] = source["active_rules"] if source is not None else None
            return state
        except FileNotFoundError:
            return state
        except (OSError, ValueError, KeyError, TypeError):
            return dict(dict.fromkeys(NAMES), rule_report_status="invalid")
