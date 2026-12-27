import json
import runpy
import tempfile
from pathlib import Path
here = Path(__file__).parent
m = runpy.run_path(str(here / "feed-settings-v013.py"))
validate = runpy.run_path(str(here / "rule-sources-v013.py"))["options"]
with tempfile.TemporaryDirectory() as d:
    p = Path(d) / "options.json"
    original = {"rule_feed":"et/open","et_pro_key":"fixture-private-key","live_capture":False}
    p.write_text(json.dumps(original))
    values = {"rule_feed":"et/pro","additional_sources":["oisf/trafficid"],"update_interval_hours":12}
    m["save"](p,values,validate)
    target = p.parent / "status/feed-settings.json"
    assert json.loads(target.read_text()) == values
    assert "fixture-private-key" not in target.read_text()
    assert m["effective"](p)["et_pro_key"] == original["et_pro_key"]
    assert m["effective"](p)["live_capture"] is False
    assert json.loads(p.read_text()) == original
    for bad in (dict(values,update_interval_hours=1),dict(values,additional_sources=["unknown"]),dict(values,et_pro_key="forbidden")):
        try:
            m["save"](p,bad,validate)
        except ValueError:
            pass
        else:
            raise AssertionError("Invalid preferences accepted")
        assert json.loads(target.read_text()) == values
print("HACZE_SCUTELIS_FEED_SETTINGS_TEST_PASSED")
