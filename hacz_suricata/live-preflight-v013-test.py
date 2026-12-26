import runpy
import tempfile
from pathlib import Path
m = runpy.run_path(str(Path(__file__).with_name("live-preflight-v013.py")))
check = m["check"]
with tempfile.TemporaryDirectory() as d:
    root = Path(d)
    def card(name, physical=True, carrier="1"):
        p = root / name
        p.mkdir()
        (p / "type").write_text("1")
        (p / "carrier").write_text(carrier)
        if physical:
            (p / "device").mkdir()
    card("veth0", False)
    assert check({}, root)["reason"] == "no_physical_interface_visible"
    card("enp2s0")
    result = check({}, root)
    assert result["selected"] == "enp2s0"
    assert result["warning"].startswith("One network card")
    assert result["reason"] == "disabled"
    assert check({"language": "sk"}, root)["warning"].startswith("Zistená")
    card("eno3", carrier="0")
    assert check({}, root)["reason"] == "selection_required"
    assert check({"capture_interface": "eno3", "live_capture": True}, root)["reason"] == "no_carrier"
    assert check({"capture_interface": "missing"}, root)["reason"] == "invalid_interface"
    assert check({"capture_interface": "enp2s0", "live_capture": True}, root)["reason"] == "capture_not_implemented"
    assert not check({"capture_interface": "enp2s0", "live_capture": True}, root)["ready"]
print("HACZ_NETWORK_PREFLIGHT_TEST_PASSED")
