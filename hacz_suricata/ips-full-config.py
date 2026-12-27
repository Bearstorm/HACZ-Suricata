"""Build an isolated candidate config, preserving unrelated base settings."""
import copy
import runpy
from pathlib import Path
import yaml
render=runpy.run_path(str(Path(__file__).with_name("ips-inline-config.py")))["render"]
def build(base,a,b,directory,rule_file="test.rules"):
    directory=Path(directory)
    if not directory.is_absolute():
        raise ValueError("Absolute isolated directory required")
    if not isinstance(rule_file,str) or not rule_file.endswith('.rules') or Path(rule_file).name != rule_file or rule_file.startswith('.'):
        raise ValueError('Invalid isolated rule filename')
    result=copy.deepcopy(base)
    fragment=yaml.safe_load(render(a,b))
    result["af-packet"]=fragment["af-packet"]
    result.setdefault("stream",{}).update(fragment["stream"])
    result["default-log-dir"]=str(directory)
    result["default-rule-path"]=str(directory)
    result["rule-files"]=[rule_file]
    # IPS history consumes EVE only. Disable independent file outputs
    # (fast, stats, packet logs, etc.) that have no IPS rotation worker.
    for output in result.get("outputs", []):
        if not isinstance(output,dict):
            raise ValueError("Invalid output configuration")
        for name,settings in output.items():
            if isinstance(settings,dict):
                if name=="eve-log":
                    settings["enabled"]=True
                    settings["filetype"]="regular"
                    settings["filename"]="eve.json"
                    settings["threaded"]=False
                    settings.pop("rotate-interval",None)
                    settings["types"]=["alert"]
                else:
                    settings["enabled"]=False
    result["unix-command"]={"enabled":True,"filename":str(directory/"command.sock")}
    return yaml.safe_dump(result,version=(1,1),explicit_start=True)
