import runpy
import tempfile
from pathlib import Path
Selection = runpy.run_path(str(Path(__file__).with_name("interface-selection-v013.py")))["Selection"]
with tempfile.TemporaryDirectory() as d:
    p = Path(d) / "status" / "interface-selection"
    s = Selection(p)
    assert s.read() == "auto"
    assert s.choices(["eno2", "eno1", "eno1"]) == ["auto", "eno1", "eno2"]
    assert s.save("eno2", ["eno1", "eno2"])
    assert Selection(p).read() == "eno2"
    assert not s.save("missing", ["eno1"])
    assert s.read() == "eno2"
    assert not s.save("../options.json", ["eno1"])
    assert s.save("auto", [])
    assert Selection(p).read() == "auto"
    assert not list(p.parent.glob(".interface-*"))
print("HACZE_SCUTELIS_INTERFACE_SELECTION_TEST_PASSED")
