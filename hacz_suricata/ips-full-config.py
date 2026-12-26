"""Build an isolated candidate config, preserving unrelated base settings."""
import copy
import runpy
from pathlib import Path
import yaml
render=runpy.run_path(str(Path(__file__).with_name("ips-inline-config.py")))["render"]
def build(base,a,b,directory):
    directory=Path(directory)
    if not directory.is_absolute():
        raise ValueError("Absolute isolated directory required")
    result=copy.deepcopy(base)
    fragment=yaml.safe_load(render(a,b))
    result["af-packet"]=fragment["af-packet"]
    result.setdefault("stream",{}).update(fragment["stream"])
    result["default-log-dir"]=str(directory)
    result["default-rule-path"]=str(directory)
    result["rule-files"]=["test.rules"]
    result["unix-command"]={"enabled":True,"filename":str(directory/"command.sock")}
    return yaml.safe_dump(result,version=(1,1),explicit_start=True)
