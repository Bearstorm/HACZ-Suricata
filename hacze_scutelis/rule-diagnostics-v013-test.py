import hashlib
import runpy
import tempfile
from pathlib import Path

m = runpy.run_path(str(Path(__file__).with_name("rule-diagnostics-v013.py")))
inventory = m["inventory"]
compare = m["compare_sources"]

with tempfile.TemporaryDirectory() as d:
    a, b = Path(d)/"a.rules", Path(d)/"b.rules"
    a.write_text('# comment\n\nalert tcp any any -> any any (sid:1; rev:1;)\nalert tcp any any -> any any (msg:"fake; sid:99;"; sid:2;)\nalert tcp any any -> any any (sid:1; rev:2;)\nalert tcp any any -> any any (gid:2; sid:1;)\ninvalid\n')
    b.write_text('alert tcp any any -> any any (sid:2;)\nalert tcp any any -> any any (sid:3;)\n')
    stats, ids = inventory(a)
    assert (stats["active_rules"], stats["unique_rule_ids"], stats["duplicate_rule_ids"], stats["unparsed_rules"]) == (5, 3, 1, 1)
    assert ids == {(1, 1), (1, 2), (2, 1)}
    assert stats["sha256"] == hashlib.sha256(a.read_bytes()).hexdigest()
    assert stats["rule_bytes"] == a.stat().st_size
    result = compare({"a": a, "b": b})
    assert result["b"]["overlap_with_previous_sources"] == 1
    assert result["b"]["additional_unique_ids"] == 1
    a.write_text("alert tcp any any -> any any (sid:1;gid:2;rev:1;)\n")
    assert inventory(a)[1] == {(2, 1)}
    a.write_text("")
    assert inventory(a)[0]["active_rules"] == 0
print("HACZE_SCUTELIS_RULE_DIAGNOSTICS_TEST_PASSED")
