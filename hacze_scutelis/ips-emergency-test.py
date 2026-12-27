import runpy
import tempfile
import unittest
from pathlib import Path
from unittest.mock import Mock,patch

HERE=Path(__file__).parent
module=runpy.run_path(str(HERE/"ips-emergency.py"))
apply=module["apply_reviewed"]
Control=runpy.run_path(str(HERE/"ips-control.py"))["Control"]
rule='alert udp any any -> any any (msg:"test"; sid:1; rev:1;)'
fp=runpy.run_path(str(HERE/"ips-rule-policy.py"))["fingerprint"](rule)

class EmergencyTests(unittest.TestCase):
    def test_emergency_rollback(self):
        with tempfile.TemporaryDirectory() as d,patch("subprocess.run"):
            root=Path(d)
            source=root/"source"
            source.write_text(rule)
            active=root/"active"
            active.write_text("previous")
            reload=Mock(side_effect=[RuntimeError(),None])
            with self.assertRaisesRegex(RuntimeError,"previous policy reloaded"):
                module["deactivate"](source,root/"config",active,"socket",reload)
            self.assertEqual(active.read_text(),"previous")
            self.assertEqual(reload.call_count,2)

    def test_transaction(self):
        for fault in ("none","stale","validation","reload","rollback"):
            with self.subTest(fault=fault), tempfile.TemporaryDirectory() as d:
                root=Path(d)
                source=root/"source"
                source.write_text(rule)
                p=root/"rules"
                p.write_text("previous")
                calls=[]
                def reload(socket):
                    calls.append(p.read_text())
                    if fault=="rollback" or (fault=="reload" and len(calls)==1):
                        raise RuntimeError("reload failure")
                def approve(approvals):
                    return apply(source,approvals,root/"config",p,"socket",reload)
                engine=Mock()
                engine.status.return_value={"state":"stopped"}
                engine.recovery_required.return_value=False
                def launch():
                    engine.status.return_value={"state":"running"}
                c=Control(engine,enabled=True,launch=launch,approve=approve)
                rev=c.execute("start")["policy_revision"]
                approvals={1:"a"*64 if fault=="stale" else fp}
                with patch("subprocess.run",side_effect=OSError() if fault=="validation" else None):
                    if fault=="none":
                        self.assertEqual(c.apply_approvals(approvals,expected_revision=rev),[])
                        self.assertEqual(calls,[rule.replace("alert","drop")+"\n"])
                        self.assertEqual(p.read_text(),calls[0])
                        self.assertEqual(c.status()["approved_rules"],approvals)
                    else:
                        with self.assertRaises(RuntimeError):
                            c.apply_approvals(approvals,expected_revision=rev)
                        self.assertEqual(p.read_text(),"previous")
                        status=c.status()
                        self.assertEqual(status["policy_known"],fault!="rollback")
                        self.assertEqual(status["policy_outcome"],{"reload":"rolled_back","rollback":"rollback_failed"}.get(fault,"validation_failed"))
                        if fault in ("validation","stale"):
                            self.assertFalse(calls)
                        else:
                            self.assertEqual(calls,[rule.replace("alert","drop")+"\n","previous"])
                with self.assertRaises(RuntimeError):
                    c.apply_approvals(approvals,expected_revision=rev)

if __name__=="__main__": unittest.main()
