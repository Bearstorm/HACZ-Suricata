import runpy, tempfile
from pathlib import Path
m=runpy.run_path(str(Path(__file__).with_name("rule-sources-v012.py")))
options=m["options"]
assert options({})==(["et/open"],24,"")
assert options({"rule_feed":"et/pro","et_pro_key":"dummy-key","additional_sources":["abuse.ch/feodotracker","abuse.ch/feodotracker"]})==(["et/pro","abuse.ch/feodotracker"],24,"dummy-key")
for bad in [{"rule_feed":"et/pro"},{"rule_feed":"invalid"},{"additional_sources":["et/pro"]},{"update_interval_hours":1},{"rule_feed":"et/pro","et_pro_key":"bad\nkey"}]:
    try: options(bad)
    except ValueError: pass
    else: raise AssertionError("Invalid options accepted")
with tempfile.TemporaryDirectory() as d:
    root=Path(d); out=root/"out"; out.mkdir(); calls=[]
    def fake(args, secret=None):
        calls.append((args,secret))
        if "--output" in args: (out/"suricata.rules").write_text("test")
    m["download"](["et/pro","abuse.ch/feodotracker"],"dummy-key",out,root,fake)
    assert all("dummy-key" not in str(args) for args,_ in calls)
    assert calls[1][1]=="dummy-key"
    assert not list(root.glob("feeds-*"))
    assert not any("et/open" in args for args,_ in calls)
    def fail(args, secret=None): raise RuntimeError("provider failed")
    try: m["download"](["et/pro"],"dummy-key",out,root,fail)
    except RuntimeError: pass
    else: raise AssertionError("Failure ignored")
    assert not list(root.glob("feeds-*"))
print("HACZE_SCUTELIS_RULE_SOURCE_TEST_PASSED")
