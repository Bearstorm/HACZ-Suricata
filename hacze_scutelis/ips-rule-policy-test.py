import runpy
import unittest
from pathlib import Path
render=runpy.run_path(str(Path(__file__).with_name("ips-rule-policy.py")))["render"]
A='alert udp any any -> any any (msg:"test"; sid:1; rev:1;)'
B='drop tcp any any -> any any (msg:"test"; sid:2; rev:1;)'
class PolicyTests(unittest.TestCase):
    def test_default_alert(self):
        self.assertEqual(render(B,[]),B.replace("drop","alert",1)+"\n")
    def test_opt_in(self):
        self.assertEqual(render(A,[1]),A.replace("alert","drop",1)+"\n")
    def test_selective(self):
        self.assertEqual(render(A+"\n"+B,[1]),A.replace("alert","drop",1)+"\n"+B.replace("drop","alert",1)+"\n")
    def test_invalid(self):
        for source,ids in [(A,[2]),(A,[True]),(A+"\n"+A,[]),("bad",[]),(A.replace("alert","pass",1),[])]:
            with self.subTest(source=source,ids=ids), self.assertRaises(ValueError):
                render(source,ids)
    def test_reviewed(self):
        module=runpy.run_path(str(Path(__file__).with_name("ips-rule-policy.py")))
        approved={1:module["fingerprint"](A)}
        for rule in (A.replace("rev:1","rev:2"),A.replace('msg:"test"','msg:"changed"')):
            result,stale=module["render_reviewed"](rule,approved)
            self.assertTrue(result.startswith("alert "))
            self.assertEqual(stale,[1])
        result,stale=module["render_reviewed"](A,approved)
        self.assertTrue(result.startswith("drop "))
        self.assertEqual(stale,[])
    def test_exception_validation(self):
        validate=runpy.run_path(str(Path(__file__).with_name("ips-rule-policy.py")))["validate_exceptions"]
        a={"kind":"rule_ip","ip":"192.0.2.1","sid":1,"reason":"False positive"}
        b={"kind":"bypass_ip","ip":"2001:0db8::1","sid":None,"reason":"Trusted host"}
        self.assertEqual(validate([]),[])
        self.assertEqual(validate([a,b])[1]["ip"],"2001:db8::1")
        for entries in ([a,a],[dict(a,ip="192.0.2.0/24")],[dict(a,sid=True)],
                        [dict(b,sid=1)],[dict(a,reason=" ")],[dict(a,ip="::")],
                        [dict(a,ip="fe80::1%eth0")],[dict(a,reason="bad\nreason")]):
            with self.subTest(entries=entries),self.assertRaises(ValueError):
                validate(entries)

    def test_persistent_exception_review(self):
        import tempfile
        module=runpy.run_path(str(Path(__file__).with_name("ips-rule-policy.py")))
        a={"kind":"rule_ip","ip":"192.0.2.1","sid":1,"reason":"False positive"}
        b={"kind":"bypass_ip","ip":"2001:db8::1","sid":None,"reason":"Trusted host"}
        with tempfile.TemporaryDirectory() as tmp:
            path=Path(tmp)/"exceptions.json"
            self.assertEqual(module["load_reviewed_exceptions"](path,A),[])
            module["save_reviewed_exceptions"](path,A,[a,b])
            rows=module["load_reviewed_exceptions"](path,A)
            self.assertEqual([r["state"] for r in rows],["unchanged","requires_explicit_review"])
            self.assertEqual(module["load_reviewed_exceptions"](path,A.replace("rev:1","rev:2"))[0]["state"],"changed")
            self.assertEqual(module["load_reviewed_exceptions"](path,B)[0]["state"],"missing")
            with self.assertRaises(ValueError):
                module["save_reviewed_exceptions"](path,B,[a])
            self.assertEqual(module["load_reviewed_exceptions"](path,A),rows)
            module["save_reviewed_exceptions"](path,A,[])
            self.assertEqual(module["load_reviewed_exceptions"](path,A),[])
            path.unlink()
            target=Path(tmp)/"other.json"
            target.write_text("[]")
            path.symlink_to(target)
            with self.assertRaises(OSError):
                module["load_reviewed_exceptions"](path,A)

    def test_remove_preserves_stale_fingerprint(self):
        import tempfile
        module=runpy.run_path(str(Path(__file__).with_name("ips-rule-policy.py")))
        a={"kind":"rule_ip","ip":"192.0.2.1","sid":1,"reason":"False positive"}
        b={"kind":"bypass_ip","ip":"2001:db8::1","sid":None,"reason":"Trusted host"}
        with tempfile.TemporaryDirectory() as tmp:
            path=Path(tmp)/"exceptions.json"
            original=module["save_reviewed_exceptions"](path,A,[a,b])
            changed=A.replace("rev:1","rev:2")
            remaining=module["remove_saved_exception"](path,changed,"bypass_ip","2001:0db8::1",None)
            self.assertEqual(len(remaining),1)
            self.assertEqual(remaining[0]["state"],"changed")
            self.assertEqual(remaining[0]["fingerprint"],original[0]["fingerprint"])
            with self.assertRaises(ValueError):
                module["remove_saved_exception"](path,changed,"bypass_ip","2001:db8::1",None)
            self.assertEqual(module["load_reviewed_exceptions"](path,changed),remaining)

    def test_add_preserves_stale_fingerprint(self):
        import tempfile
        module=runpy.run_path(str(Path(__file__).with_name("ips-rule-policy.py")))
        a={"kind":"rule_ip","ip":"192.0.2.1","sid":1,"reason":"False positive"}
        b={"kind":"bypass_ip","ip":"2001:db8::1","sid":None,"reason":"Trusted host"}
        with tempfile.TemporaryDirectory() as tmp:
            path=Path(tmp)/"exceptions.json"
            original=module["save_reviewed_exceptions"](path,A,[a])
            changed=A.replace("rev:1","rev:2")
            rows=module["add_saved_exception"](path,changed,b)
            self.assertEqual(len(rows),2)
            self.assertEqual(rows[0]["state"],"changed")
            self.assertEqual(rows[0]["fingerprint"],original[0]["fingerprint"])
            self.assertEqual(rows[1]["state"],"requires_explicit_review")
            with self.assertRaises(ValueError):
                module["add_saved_exception"](path,changed,b)
            self.assertEqual(module["load_reviewed_exceptions"](path,changed),rows)

    def test_exception_table_escapes_reason(self):
        render=runpy.run_path(str(Path(__file__).with_name("ips-controls-panel.py")))["render_exception_drafts"]
        markup=render([{"kind":"rule_ip","ip":"192.0.2.1","sid":1,"reason":"<script>bad</script>","state":"changed"}])
        self.assertIn("IP + SID",markup)
        self.assertIn("&lt;script&gt;",markup)
        self.assertNotIn("<script>",markup)
        self.assertIn("nie sú aplikované",markup)
        self.assertIn("Žiadne uložené výnimky",render([]))

    def test_exception_forms(self):
        forms=runpy.run_path(str(Path(__file__).with_name("ips-controls-panel.py")))["render_exception_forms"]
        markup=forms([{"kind":"rule_ip","ip":"192.0.2.1","sid":1}],"token")
        for value in ('value="rule_ip"','value="bypass_ip"','value="remove"','value="draft"','name="csrf"','action="./ips/exception-drafts"'):
            self.assertIn(value,markup)
        self.assertIn("bez aktivácie",markup)
        self.assertNotIn('action="./ips/approvals"',markup)

    def test_saved_approval_draft(self):
        import tempfile
        module=runpy.run_path(str(Path(__file__).with_name("ips-rule-policy.py")))
        approved={1:module["fingerprint"](A)}
        with tempfile.TemporaryDirectory() as tmp:
            path=Path(tmp)/"approvals.json"
            self.assertEqual(module["load_approval_draft"](path,A),[])
            rows=module["save_approval_draft"](path,A,approved)
            self.assertEqual(rows[0]["state"],"unchanged")
            changed=A.replace("rev:1","rev:2")
            self.assertEqual(module["load_approval_draft"](path,changed)[0]["state"],"review_required")
            with self.assertRaises(ValueError):
                module["save_approval_draft"](path,changed,approved)
            self.assertEqual(module["load_approval_draft"](path,A),rows)
            module["save_approval_draft"](path,A,{})
            self.assertEqual(module["load_approval_draft"](path,A),[])

    def test_host_compilation(self):
        module=runpy.run_path(str(Path(__file__).with_name("ips-rule-policy.py")))
        host=dict(kind="bypass_ip",ip="2001:db8::1",reason="review",sid=None)
        scoped=dict(kind="rule_ip",ip="192.0.2.1",reason="review",sid=1)
        saved=module["exception_catalog"](A,[host,scoped])
        compile=module["render_exception_policy"]
        approvals={1:module["fingerprint"](A)}
        result,stale=compile(A,approvals,saved)
        self.assertFalse(stale)
        self.assertEqual(result.count("alert udp"),2)
        self.assertEqual(result.count("HACZE SCUTELIS SID 1"),2)
        self.assertIn("drop udp [!192.0.2.1,!2001:db8::1]",result)
        self.assertNotIn("pass ",result)
        generated=module["SID"].findall(result)[0]
        with self.assertRaises(ValueError):
            compile(A+"\n"+B.replace("sid:2","sid:"+generated),approvals,saved)
        for rule in (B.replace("tcp any","tcp $HOME_NET"),B.replace("sid:","flowbits:set,x; sid:")):
            with self.assertRaises(ValueError):
                compile(A+"\n"+rule,{**approvals,2:module["fingerprint"](rule)},saved)

    def test_scoped_tab_and_missing_approval(self):
        module=runpy.run_path(str(Path(__file__).with_name("ips-rule-policy.py")))
        rule=A.replace("alert ","alert\t")
        entry=dict(kind="rule_ip",ip="192.0.2.1",sid=1,reason="review")
        saved=module["exception_catalog"](rule,[entry])
        for approvals in ({},{1:"0"*64}):
            with self.assertRaises(ValueError):
                module["render_exception_policy"](rule,approvals,saved)
        result,stale=module["render_exception_policy"](rule,{1:saved[0]["fingerprint"]},saved)
        self.assertEqual(stale,[])
        self.assertEqual(result.count("[!192.0.2.1]"),2)

    def test_scoped_exception_candidate(self):
        module=runpy.run_path(str(Path(__file__).with_name("ips-rule-policy.py")))
        source=A+"\n"+B
        approvals={1:module["fingerprint"](A),2:module["fingerprint"](B)}
        entry={"kind":"rule_ip","ip":"192.0.2.1","sid":1,"reason":"False positive"}
        saved=module["exception_catalog"](source,[entry])
        result,stale=module["render_exception_policy"](source,approvals,saved)
        lines=result.splitlines()
        self.assertIn("drop udp [!192.0.2.1] any -> [!192.0.2.1] any",lines[0])
        self.assertEqual(lines[1],B)
        self.assertEqual(stale,[])
        with self.assertRaises(ValueError):
            module["render_exception_policy"](source.replace("rev:1","rev:2"),approvals,saved)
        self.assertEqual(module["render_exception_policy"](source,approvals,[]),module["render_reviewed"](source,approvals))
        unsupported=A.replace("udp any","udp $HOME_NET")
        with self.assertRaises(ValueError):
            module["render_exception_policy"](unsupported,{1:module["fingerprint"](unsupported)},module["exception_catalog"](unsupported,[entry]))

if __name__=="__main__":
    unittest.main()
