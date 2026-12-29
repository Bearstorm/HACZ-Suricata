"""Every text of the IPS pages comes out in one language."""
import ast
import re
import runpy
from pathlib import Path

here = Path(__file__)
localize = runpy.run_path(str(here.with_name("localize-v020.py")))["localize"]
panel = runpy.run_path(str(here.with_name("ips-controls-panel.py")))

# Nothing written as "one / other" may be left, whichever file it comes from.
mixed = re.compile(r"[A-Za-zÁ-ž)>.:] / [A-Za-zÁ-ž(<]")
for name in ("ips-controls-panel.py", "ips-history-panel.py"):
    for node in ast.walk(ast.parse(here.with_name(name).read_text())):
        if isinstance(node, ast.Constant) and isinstance(node.value, str) and mixed.search(node.value):
            for slovak in (True, False):
                out = localize(node.value, slovak)
                assert not mixed.search(out), (name, node.value, out)

status = {"process": {"state": "running"}, "recovery_required": False, "policy_state": "blocking", "approved_rules": {1: "a"},
          "storage_pressure": True, "controls_enabled": True, "active_exceptions": [], "policy_revision": "0" * 32}
admin = {"verified": True, "admin": True, "id": "x"}
drafts = [{"kind": "bypass_ip", "ip": "192.168.50.4", "sid": None, "reason": "Teraz / Current", "state": "changed"}]
pages = (panel["render"](status, admin, "c", enabled=True, deactivate_available=True) + panel["render_scoped"](status, "c")
         + panel["render_exception_drafts"](drafts) + panel["render_exception_forms"](drafts, "c")
         + panel["render_saved_approvals"]([{"sid": 2, "state": "unchanged", "fingerprint": "f"}], {}, "c", "0" * 32))
english, slovak = localize(pages, False), localize(pages, True)
for text in ("Disable blocking", "Storage is critical", "Blocking rules: 1", "Manage exception drafts", "Restore SID"):
    assert text in english, text
for text in ("Deaktivovať blokovanie", "Úložisko", "Správa pripravených", "Obnoviť SID"):
    assert text in slovak and text not in english, text
for text in ("Start IPS", "Disable blocking", "Manage exception", "Draft", "Cancel"):
    assert text not in slovak, text
letters = re.compile(r"[áäčďéíĺľňóôŕšťúýžÁČĎÉÍĽŇÓŠŤÚÝŽ]")
visible = re.sub(r"<[^>]*>", " ", english)
assert not letters.search(visible), letters.search(visible) and visible[max(0, letters.search(visible).start() - 60):][:120]
# Data typed by people is left alone, and times follow the language.
assert localize("<td>2026-12-29T22:05:00</td><td>Typ</td>", True) == "<td>29.12.2026 22:05</td><td>Typ</td>"
assert localize("<td>2026-12-29T22:05:00</td>", False) == "<td>Dec 29, 2026, 10:05 PM</td>"
# The whole IPS tab of the dashboard, with controls, diagnostics and audit.
import json
import tempfile
web = runpy.run_path(str(here.with_name("web-v013.py")))
with tempfile.TemporaryDirectory() as d:
    root = Path(d)
    (root / "status").mkdir()
    (root / "status/ips-audit.jsonl").write_text(json.dumps({"time": "2026-12-29T22:05:00+00:00", "action": "start", "outcome": ""}) + "\n")
    web["page"].__globals__["ROOT"] = root
    state = dict(status, policy_outcome="applied")
    controls = panel["render"](state, admin, "c", enabled=True, deactivate_available=True) + web["diagnostics"](root, state) + web["audit_view"](root)
    for language, unwanted in (("sk", ("Start IPS", "Engine", "Disable blocking", "Last save", "Outcome")),
                               ("en", ("Proces", "Politika", "Posledn", "Zastaviť", "Výsledok"))):
        (root / "options.json").write_text(json.dumps({"language": language, "live_capture": False}))
        tab = web["page"](language, "", controls).split('id="ips"')[1].split('<div class="tab"')[0]
        text = re.sub(r"<[^>]*>", " ", tab)
        for word in unwanted:
            assert word not in text, (language, word, text[max(0, text.find(word) - 80):][:160])
        assert not re.search(r"[A-Za-zÁ-ž)] / (I |[A-ZÁ-Ž])", text), (language, re.search(r".{40}[A-Za-zÁ-ž)] / (I |[A-ZÁ-Ž]).{40}", text))

print("HACZE SCUTELIS LANGUAGE OF IPS PAGES TESTS PASSED")
