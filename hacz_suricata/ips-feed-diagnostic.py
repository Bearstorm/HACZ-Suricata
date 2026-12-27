"""CI-only diagnostics for fixed public feeds; never accepts credentials."""
import subprocess
import tempfile
from pathlib import Path

sources=("oisf/trafficid","abuse.ch/sslbl-blacklist","abuse.ch/feodotracker")
failed=[]
for source in sources:
    with tempfile.TemporaryDirectory(prefix="hacz-public-") as tmp:
        root=Path(tmp)
        cmd=["suricata-update","--data-dir",str(root/"state")]
        try:
            for args in (["update-sources"],["enable-source","et/open"],["enable-source",source],["--output",str(root/"rules"),"--no-test","--no-reload"]):
                print("PUBLIC FEED",source,args[0],flush=True)
                subprocess.run(cmd+args,check=True,timeout=600)
            rules=root/"rules"/"suricata.rules"
            assert rules.stat().st_size>10000
            subprocess.run(["suricata","-T","-c","/etc/suricata/suricata.yaml","-S",str(rules),"-l",tmp],check=True,timeout=180)
        except (subprocess.SubprocessError,OSError,AssertionError) as exc:
            print("PUBLIC FEED FAILED",source,type(exc).__name__,flush=True)
            failed.append(source)
if failed:
    raise SystemExit("Failed public sources: "+", ".join(failed))
