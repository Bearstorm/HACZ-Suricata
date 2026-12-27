import json
import runpy
import tempfile
from pathlib import Path

read = runpy.run_path(str(Path(__file__).with_name("capture-status-v013.py")))["read"]
with tempfile.TemporaryDirectory() as d:
    root = Path(d)
    path = root / "status/capture.json"
    assert not read(root, 100)["live_capture"]
    path.parent.mkdir()
    def write(**kwargs):
        path.write_text(json.dumps(kwargs))
    write(live_capture=True, capture_reason="process_running", active_interface="eno1", timestamp=100)
    assert read(root, 101)["live_capture"]
    assert read(root, 101)["active_interface"] == "eno1"
    assert not read(root, 131)["live_capture"]
    assert not read(root, 99)["live_capture"]
    write(live_capture=False, capture_reason="storage_limit", active_interface="eno1", timestamp=100)
    assert read(root, 101)["mode"] == "diagnostic"
    assert read(root, 101)["active_interface"] is None
    assert read(root, 101)["capture_reason"] == "storage_limit"
    path.write_text("{")
    assert not read(root, 101)["live_capture"]
print("HACZE_SCUTELIS_CAPTURE_STATUS_TEST_PASSED")
