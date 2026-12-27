import runpy
import html
import subprocess
import unittest
import tempfile
import json
from pathlib import Path
from datetime import datetime,timezone
web=runpy.run_path("/web-v013.py")
panel=web["ips_panel"]
runtime_panel=web["ips_runtime_panel"]
def t(en,sk): return en
def escape(value): return html.escape(str(value if value is not None else '—'),quote=True)
class PanelTests(unittest.TestCase):
    def test_inventory(self):
        self.assertIn("1500",panel(t,escape,lambda:{"eth0":{"physical":True,"mtu":1500}}))
        self.assertIn("&lt;test&gt;",panel(t,escape,lambda:{"<test>":{"physical":True,"mtu":1500}}))
        self.assertIn("No physical",panel(t,escape,lambda:{}))
    def test_errors(self):
        for error,expected in [(OSError(),"files unavailable"),(subprocess.TimeoutExpired("ip",10),"timed out"),(subprocess.CalledProcessError(1,"ip"),"query failed"),(ValueError(),"Invalid inventory")]:
            def fail(): raise error
            self.assertIn(expected,panel(t,escape,fail))
    def test_packaged_reader(self):
        self.assertIn("No physical",panel(t,escape))
    def test_runtime_panel(self):
        result=runtime_panel(t,escape,lambda:{"reason":"<test>","ready":True,"activation_available":True})
        self.assertIn("activation unavailable",result)
        self.assertIn("&lt;test&gt;",result)
        self.assertIn("not physical bypass",result)
        self.assertNotIn("<button",result)
    def test_runtime_error(self):
        def fail(): raise OSError("private")
        result=runtime_panel(t,escape,fail)
        self.assertIn("unknown",result)
        self.assertNotIn("private",result)
    def test_packaged_history_pipeline(self):
        service=runpy.run_path("/opt/hacze_scutelis/ips/ips-history-service.py")
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp)
            logs=root/"logs"
            logs.mkdir()
            state=root/"ips-history"
            self.assertEqual(service["tick"](logs,state,min_free=0)["state"],"waiting_for_eve")
            event={"timestamp":datetime.now(timezone.utc).isoformat(),"event_type":"alert","src_ip":"192.0.2.1","alert":{"action":"blocked","signature_id":123,"signature":"<test>"}}
            (logs/"eve.json").write_text(json.dumps(event)+"\n")
            self.assertEqual(service["tick"](logs,state,min_free=0)["events"],1)
            self.assertEqual(service["tick"](logs,state,min_free=0)["events"],0)
            view=web["ips_history_view"]
            result=view("verdict=blocked&signature_id=123",root)
            self.assertIn("Zablokované",result)
            self.assertIn("&lt;test&gt;",result)
            self.assertIn("Žiadne",view("verdict=detected",root))
            self.assertIn("nedostupná",view("ip=x&ip=y",root))
            self.assertIn("nedostupná",view("unknown=1",root))
            self.assertEqual(service["tick"](logs,state,min_free=10**30)["state"],"storage_guard")
            self.assertIn("Zablokované",view("",root))
    def test_rotation_open_inode_and_retry(self):
        service=runpy.run_path("/opt/hacze_scutelis/ips/ips-history-service.py")
        store=runpy.run_path("/opt/hacze_scutelis/ips/ips-history-store.py")
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp)
            logs=root/"logs"
            logs.mkdir()
            state=root/"history"
            eve=logs/"eve.json"
            pending=logs/"eve.json.pending"
            def event(sid):
                return json.dumps({"timestamp":datetime.now(timezone.utc).isoformat(),
                    "event_type":"alert","alert":{"signature_id":sid,"action":"allowed"}})+"\n"
            eve.write_text(event(101))
            attempts=[]
            def reopen():
                attempts.append(1)
                if len(attempts)==1:
                    return False
                eve.write_text(event(103))
                return True
            def tick(**kw):
                return service["tick"](logs,state,min_free=0,rotate_bytes=1,reopen=reopen,**kw)
            with eve.open("a") as old:
                self.assertEqual(tick()["state"],"rotation_pending")
                self.assertTrue(pending.exists())
                old.write(event(102))
                old.flush()
                self.assertEqual(tick()["state"],"rotation_pending")
                self.assertEqual(len(attempts),1)
                (state/"reopen.retry").unlink()
                self.assertEqual(tick()["state"],"rotation_pending")
                self.assertEqual(len(attempts),2)
                self.assertTrue(pending.exists())
                self.assertTrue(eve.exists())
            self.assertEqual(tick()["state"],"ok")
            self.assertFalse(pending.exists())
            self.assertFalse((state/"cursor.json").exists())
            result=service["tick"](logs,state,min_free=0)
            self.assertEqual(result["events"],1)
            rows=store["read"](state/"history.sqlite")
            self.assertEqual({row["signature_id"] for row in rows},{"101","102","103"})

    def test_pressure_reclaims_only_closed_committed_log(self):
        service=runpy.run_path("/opt/hacze_scutelis/ips/ips-history-service.py")
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp)
            logs=root/"logs"
            logs.mkdir()
            state=root/"history"
            eve=logs/"eve.json"
            pending=logs/"eve.json.pending"
            event=json.dumps({"timestamp":datetime.now(timezone.utc).isoformat(),
                "event_type":"alert","alert":{"signature_id":123,"action":"blocked"}})+"\n"
            eve.write_text(event)
            service["tick"](logs,state,min_free=0)
            eve.rename(pending)
            with pending.open("ab") as handle:
                self.assertEqual(service["tick"](logs,state,min_free=10**30)["state"],"storage_guard")
                self.assertTrue(pending.exists())
            with pending.open("a") as handle:
                handle.write(event)
            self.assertEqual(service["tick"](logs,state,min_free=10**30)["state"],"storage_guard")
            self.assertTrue(pending.exists())
            # Commit the remaining bytes while the old inode is still open.
            with pending.open("ab"):
                service["tick"](logs,state,min_free=0,reopen=lambda:True)
                size=pending.stat().st_size
            result=service["tick"](logs,state,min_free=10**30)
            self.assertEqual(result["reclaimed_bytes"],size)
            self.assertFalse(pending.exists())
            self.assertTrue((state/"history.sqlite").is_file())

    def test_closed_pending_partial_tail(self):
        service=runpy.run_path("/opt/hacze_scutelis/ips/ips-history-service.py")
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp)
            logs=root/"logs"
            logs.mkdir()
            state=root/"history"
            pending=logs/"eve.json.pending"
            tail=b'{"event_type":"alert"'
            pending.write_bytes(tail)
            with pending.open("ab"):
                self.assertEqual(service["tick"](logs,state,min_free=0,reopen=lambda:True)["state"],"rotation_pending")
                self.assertTrue(pending.exists())
            self.assertEqual(service["tick"](logs,state,min_free=10**30)["state"],"storage_guard")
            self.assertTrue(pending.exists())
            result=service["tick"](logs,state,min_free=0)
            self.assertEqual(result["terminal_tail_bytes"],len(tail))
            self.assertFalse(pending.exists())
            self.assertEqual((state/"rotation-tail.bin").read_bytes(),tail)

    def test_closed_pending_oversized_tail(self):
        service=runpy.run_path("/opt/hacze_scutelis/ips/ips-history-service.py")
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp)
            logs=root/"logs"
            logs.mkdir()
            state=root/"history"
            pending=logs/"eve.json.pending"
            pending.write_bytes(b"x"*70000)
            result=service["tick"](logs,state,min_free=0)
            self.assertEqual(result["oversized"],1)
            self.assertFalse(pending.exists())

class HandlerTests(unittest.TestCase):
    def setUp(self):
        import io
        from email.message import Message
        from unittest.mock import Mock
        self.handler=object.__new__(web["Handler"])
        h=self.handler
        h.client_address=("172.30.32.2",12345)
        h.headers=Message()
        h.headers["X-Remote-User-Id"]="a"*32
        h.headers["X-Remote-User-Groups"]="system-admin"
        h.headers["Content-Type"]="application/x-www-form-urlencoded"
        h.send=Mock()
        h.send_response=Mock()
        h.send_header=Mock()
        h.end_headers=Mock()
        h.path="/ips/action"
        self.engine=Mock()
        self.engine.status.return_value={"state":"running","exit_code":None}
        self.engine.recovery_required.return_value=False
        Control=runpy.run_path("/opt/hacze_scutelis/ips/ips-control.py")["Control"]
        self.control=Control(self.engine,enabled=True)
        h.ips_control=self.control
        h.ips_trusted_supervisor=True

    def submit(self,body):
        import io
        h=self.handler
        if "Content-Length" in h.headers:
            del h.headers["Content-Length"]
        h.headers["Content-Length"]=str(len(body))
        h.rfile=io.BytesIO(body)
        h.do_POST()

    def test_scoped_http_review_and_confirmation(self):
        import re
        from unittest.mock import Mock,patch
        from urllib.parse import urlencode
        h=self.handler
        policy=runpy.run_path("/opt/hacze_scutelis/ips/ips-rule-policy.py")
        scoped=Mock(return_value=[])
        self.engine.status.return_value={"state":"stopped"}
        def launch():
            self.engine.status.return_value={"state":"running"}
        control=type(self.control)(self.engine,enabled=True,launch=launch,
            approve=Mock(return_value=[]),approve_exceptions=scoped)
        h.ips_control=control
        control.execute("start")
        rule='alert tcp any any -> any any (msg:"test"; sid:123; rev:1;)'
        approvals={123:policy["fingerprint"](rule)}
        control.apply_approvals(approvals)
        with tempfile.TemporaryDirectory() as tmp, patch.dict(h.ips_post.__globals__,ROOT=Path(tmp)):
            root=Path(tmp)
            (root/"ips-runtime").mkdir()
            (root/"status").mkdir()
            (root/"ips-runtime/source.rules").write_text(rule+"\n")
            saved=root/"status/ips-exceptions.json"
            entry=dict(kind="rule_ip",ip="192.0.2.1",sid=123,reason="<test>")
            save=policy["save_reviewed_exceptions"]
            save(saved,rule,[entry])
            self.assertIn("./ips/scoped-preview",h.ips_controls())
            def review(kind="scoped"):
                h.path="/ips/"+kind+"-preview"
                form=dict(csrf=h.ips_context()[1],revision=control.status()["policy_revision"])
                self.submit(urlencode(form).encode())
                code,page=h.send.call_args.args
                self.assertEqual(code,200)
                self.assertIn("&lt;test&gt;",page)
                h.path="/ips/"+kind+"-confirm"
                return dict(form,seal=re.search('name="seal" value="([^"]+)"',page)[1])
            def reject(form,status):
                h.send.reset_mock()
                self.submit(urlencode(form).encode())
                self.assertEqual(h.send.call_args.args[0],status)
            form=review()
            reject(form,400)
            form["confirm"]="apply-scoped"
            reject(dict(form,csrf="other"),403)
            reject(dict(form,revision="0"*32),409)
            h.ips_trusted_supervisor=False
            reject(form,403)
            h.ips_trusted_supervisor=True
            save(saved,rule,[dict(entry,reason="changed")])
            reject(form,403)
            scoped.assert_not_called()
            save(saved,rule,[entry])
            self.submit(urlencode(form).encode())
            h.send_response.assert_called_once_with(303)
            scoped.assert_called_once_with(approvals,exceptions=[dict(entry,fingerprint=approvals[123])])
            reject(form,409)
            save(saved,rule,[])
            clear=review()
            self.assertEqual(scoped.call_count,1)
            self.submit(urlencode(dict(clear,confirm="apply-scoped")).encode())
            scoped.assert_called_with(approvals,exceptions=[])
            host=dict(kind="bypass_ip",ip="192.0.2.30",sid=None,reason="<test>")
            save(saved,rule,[host,entry])
            new=review("host")
            reject(dict(new,confirm="apply-scoped"),400)
            h.path="/ips/scoped-confirm"
            reject(dict(new,confirm="apply-scoped"),403)
            h.path="/ips/host-confirm"
            hostform=dict(new,confirm="apply-host")
            save(saved,rule,[dict(host,reason="changed")])
            reject(hostform,403)
            save(saved,rule,[host,entry])
            self.submit(urlencode(hostform).encode())
            active=dict(host,fingerprint=None)
            scoped.assert_called_with(approvals,exceptions=[active])
            reject(hostform,409)
            self.assertIn("192.0.2.30",h.ips_controls())
            with self.assertRaises(ValueError):
                control.apply_approvals({},expected_revision=control.status()["policy_revision"])
            save(saved,rule,[])
            self.submit(urlencode(dict(review("host"),confirm="apply-host")).encode())
            self.assertEqual(control.status()["active_exceptions"],[])

    def test_diagnostics_and_audit(self):
        from unittest.mock import patch,Mock
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp)
            for name in ("rules","ips-runtime"):
                (root/name).mkdir()
            (root/"rules/suricata.rules").write_text("new")
            (root/"ips-runtime/source.rules").write_text("old")
            service=runpy.run_path("/opt/hacze_scutelis/ips/ips-history-service.py")
            service["publish_health"](root/"ips-history",{"state":"rotation_pending"})
            before=dict(process={"state":"running"},policy_state="blocking",approved_rules={1:"a",2:"b"},
                        policy_revision="a",active_exceptions=[])
            after=dict(before,policy_revision="b",policy_outcome="applied",approved_rules={2:"b",3:"c"})
            view=web["diagnostics"](root,after)
            for term in ("Different","rotation_pending","Applied"):
                self.assertIn(term,view)
            self.assertEqual(web["changed_sids"](before,after),[1,3])
            self.assertIsNone(web["changed_sids"](before,dict(after,policy_state="unknown")))
            host=dict(kind="bypass_ip",ip="192.0.2.1",sid=None,reason="example")
            self.assertEqual(web["changed_sids"](before,dict(before,active_exceptions=[host])),[1,2])
            with patch("shutil.disk_usage",return_value=Mock(free=10**11)):
                self.assertTrue(web["audit_ips"](root,"admin","apply_policy",204,before,after))
            self.assertIn("[1, 3]",web["audit_view"](root))

    def test_default_disabled(self):
        self.handler.ips_trusted_supervisor=False
        self.assertEqual(self.handler.ips_controls(),"")
        self.submit(b"action=stop")
        self.handler.send.assert_called_once_with(403,"Forbidden")
        self.engine.stop.assert_not_called()

    def test_admin_action(self):
        h=self.handler
        identity,token=h.ips_context()
        self.assertEqual(identity["id"],"a"*32)
        self.assertIn('value="stop"',h.ips_controls())
        self.submit(("action=stop&confirm=stop&csrf="+token).encode())
        h.send_response.assert_called_once_with(303)
        self.engine.stop.assert_called_once_with()

    def test_token_bound_to_user(self):
        h=self.handler
        _,token=h.ips_context()
        h.headers.replace_header("X-Remote-User-Id","b"*32)
        self.submit(("action=stop&confirm=stop&csrf="+token).encode())
        h.send.assert_called_once_with(403,"IPS action rejected")
        self.engine.stop.assert_not_called()

    def test_nonadmin(self):
        h=self.handler
        h.headers.replace_header("X-Remote-User-Groups","system-users")
        self.assertEqual(h.ips_controls(),"")
        self.submit(b"action=stop")
        h.send.assert_called_once_with(403,"Forbidden")
        self.engine.stop.assert_not_called()

    def test_all_ips_posts_require_admin(self):
        h=self.handler
        h.headers.replace_header("X-Remote-User-Groups","system-users")
        before=self.control.status()
        for endpoint in ("host-preview","host-confirm","scoped-preview","scoped-confirm",
                         "exception-drafts","action","preview","approvals"):
            with self.subTest(endpoint=endpoint):
                h.path="/ips/"+endpoint
                h.send.reset_mock()
                self.submit(b"action=stop&confirm=stop")
                h.send.assert_called_once_with(403,"Forbidden")
        self.assertEqual(self.control.status(),before)
        self.engine.stop.assert_not_called()

    def test_settings_token_cannot_stop_ips(self):
        h=self.handler
        _,settings_token=h.admin_context("settings")
        self.assertNotEqual(settings_token,h.ips_context()[1])
        self.submit(("action=stop&confirm=stop&csrf="+settings_token).encode())
        h.send.assert_called_once_with(403,"IPS action rejected")
        self.engine.stop.assert_not_called()

    def test_transfer_encoding_denied(self):
        h=self.handler
        h.headers["Transfer-Encoding"]="chunked"
        self.submit(b"action=stop")
        h.send.assert_called_once_with(400,"Invalid request")
        self.engine.stop.assert_not_called()

class ScopedControlTests(unittest.TestCase):
    def test_explicit_revision_and_preserved_exceptions(self):
        from unittest.mock import Mock
        Control=runpy.run_path("/opt/hacze_scutelis/ips/ips-control.py")["Control"]
        engine=Mock()
        engine.status.return_value={"state":"stopped"}
        engine.recovery_required.return_value=False
        def launch():
            engine.status.return_value={"state":"running"}
        approve=Mock(return_value=[])
        scoped=Mock(return_value=[])
        control=Control(engine,enabled=True,launch=launch,approve=approve,
                        approve_exceptions=scoped,deactivate=Mock())
        control.execute("start")
        approvals={123:"a"*64}
        rows=[{"kind":"rule_ip","ip":"192.0.2.1","sid":123,"reason":"test","fingerprint":"a"*64}]
        with self.assertRaises(RuntimeError):
            control.apply_approvals(approvals,exceptions=rows)
        rev=control.status()["policy_revision"]
        for invalid in [rows+rows,[dict(rows[0],ip="192.0.2.0/24")],
                        [dict(rows[0],reason="")],[dict(rows[0],unexpected=True)]]:
            with self.assertRaises(ValueError):
                control.apply_approvals(approvals,expected_revision=rev,exceptions=invalid)
            self.assertEqual(control.status()["policy_revision"],rev)
            self.assertEqual(control.status()["active_exceptions"],[])
            scoped.assert_not_called()
        control.apply_approvals(approvals,expected_revision=rev,exceptions=rows)
        self.assertEqual(control.status()["active_exceptions"],rows)
        with self.assertRaises(RuntimeError):
            control.apply_approvals(approvals,expected_revision=rev,exceptions=[])
        control.apply_approvals(approvals)
        scoped.assert_called_with(approvals,exceptions=rows)
        with self.assertRaises(ValueError):
            control.apply_approvals({})
        self.assertEqual(control.status()["active_exceptions"],rows)
        control.apply_approvals(approvals,expected_revision=control.status()["policy_revision"],exceptions=[])
        self.assertEqual(control.status()["active_exceptions"],[])
        control.execute("deactivate")
        self.assertEqual(control.status()["active_exceptions"],[])

class ScopedPreviewTests(unittest.TestCase):
    def test_preview_confirmation_and_changed_draft(self):
        from unittest.mock import Mock
        adapter=runpy.run_path("/opt/hacze_scutelis/ips/ips-http-adapter.py")
        policy=runpy.run_path("/opt/hacze_scutelis/ips/ips-rule-policy.py")
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp)
            source=root/"source.rules"
            saved=root/"exceptions.json"
            rule='alert tcp any any -> any any (msg:"test"; sid:123; rev:1;)'
            source.write_text(rule+"\n")
            fp=policy["fingerprint"](rule)
            entry={"kind":"rule_ip","ip":"192.0.2.1","sid":123,"reason":"review"}
            policy["save_reviewed_exceptions"](saved,source.read_text(),[entry])
            control=Mock()
            revision="a"*32
            control.status.return_value={"process":{"state":"running"},"controls_enabled":True,
                "recovery_required":False,"approved_rules":{123:fp},"policy_revision":revision,
                "active_exceptions":[]}
            args=dict(source=source,saved=saved,revision=revision)
            current,desired=adapter["scoped_preview"](control,**args)
            self.assertEqual(current,[])
            self.assertEqual(desired,[dict(entry,fingerprint=fp)])
            control.apply_approvals.assert_not_called()
            key=b"test-key"
            seal=adapter["scoped_seal"](key,"csrf",revision,desired)
            confirm=dict(**args,csrf="csrf",seal=seal,key=key)
            with self.assertRaises(PermissionError):
                adapter["scoped_confirm"](control,**dict(confirm,csrf="other"))
            policy["save_reviewed_exceptions"](saved,source.read_text(),[dict(entry,reason="edited")])
            with self.assertRaises(PermissionError):
                adapter["scoped_confirm"](control,**confirm)
            control.apply_approvals.assert_not_called()
            policy["save_reviewed_exceptions"](saved,source.read_text(),[entry])
            adapter["scoped_confirm"](control,**confirm)
            control.apply_approvals.assert_called_once_with({123:fp},expected_revision=revision,exceptions=desired)

if __name__=="__main__": unittest.main()

