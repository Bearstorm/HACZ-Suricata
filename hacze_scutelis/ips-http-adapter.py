"""Experimental HTTP adapter; no listening socket or production route is created here."""
from urllib.parse import parse_qs
import runpy
import secrets
import hashlib
import hmac
import json
import re
import subprocess
from pathlib import Path
dispatch=runpy.run_path(str(Path(__file__).with_name("ips-http-dispatch.py")))["dispatch"]
def handle(control, *, method, peer, headers, body, expected_csrf, trusted_supervisor=False):
    if method!="POST":
        return 405
    if len(headers.get_all("Content-Type",[]))!=1 or headers.get_content_type()!="application/x-www-form-urlencoded":
        return 415
    if not isinstance(body,bytes) or not 0<len(body)<=1024:
        return 400
    try:
        fields=parse_qs(body.decode("utf-8"),strict_parsing=True,keep_blank_values=True,max_num_fields=3,errors="strict")
        if set(fields)!={"action","confirm","csrf"} or any(len(v)!=1 for v in fields.values()):
            return 400
        dispatch(control,method=method,peer=peer,headers=headers,csrf=fields["csrf"][0],expected_csrf=expected_csrf,form={k:fields[k][0] for k in ("action","confirm")},trusted_supervisor=trusted_supervisor)
        return 204
    except PermissionError:
        return 403
    except (ValueError,UnicodeError):
        return 400
    except RuntimeError:
        return 409
    except (OSError,subprocess.SubprocessError):
        return 503

def handle_approvals(control, *, method, peer, headers, body, expected_csrf, trusted_supervisor=False, require_revision=False, require_seal=False, seal_key=None):
    """Apply a complete reviewed policy via an authenticated, bounded request."""
    if method!="POST":
        return 405
    principal=runpy.run_path(str(Path(__file__).with_name("ips-ingress-auth.py")))["principal"]
    identity=principal(peer,headers,trusted_supervisor=trusted_supervisor)
    if not identity or identity.get("admin") is not True:
        return 403
    if len(headers.get_all("Content-Type",[]))!=1 or headers.get_content_type()!="application/x-www-form-urlencoded":
        return 415
    if not isinstance(body,bytes) or not 0<len(body)<=16384:
        return 400
    try:
        fields=parse_qs(body.decode("utf-8"),strict_parsing=True,keep_blank_values=True,max_num_fields=132,errors="strict")
        if set(fields)-{"csrf","confirm","rule","revision","seal"} or len(fields.get("csrf",[]))!=1 or fields.get("confirm")!=["apply"]:
            return 400
        if not isinstance(expected_csrf,str) or not expected_csrf or not secrets.compare_digest(fields["csrf"][0].encode(),expected_csrf.encode()):
            return 403
        approvals={}
        for value in fields.get("rule",[]):
            match=re.fullmatch(r"([1-9][0-9]{0,9}):([a-f0-9]{64})",value)
            if not match or int(match[1])>4294967295 or int(match[1]) in approvals:
                return 400
            approvals[int(match[1])]=match[2]
        if len(approvals)>128:
            return 400
        revision=fields.get("revision",[])
        if require_revision or revision:
            if len(revision)!=1 or not re.fullmatch(r"[a-f0-9]{32}",revision[0]):
                return 400
            if require_seal:
                seal=fields.get("seal",[])
                if not seal_key or len(seal)!=1 or not secrets.compare_digest(seal[0].encode(),policy_seal(seal_key,expected_csrf,revision[0],approvals).encode()):
                    return 403
            control.apply_approvals(approvals,expected_revision=revision[0])
        else:
            control.apply_approvals(approvals)
        return 204
    except PermissionError:
        return 403
    except (ValueError,UnicodeError):
        return 400
    except RuntimeError:
        return 409
    except (OSError,subprocess.SubprocessError):
        return 503

def scoped_seal(key, csrf, revision, rows, host=False):
    """Bind the exact reviewed exception records to the administrator and revision."""
    payload=json.dumps(["ips-host-v1" if host else "ips-scoped-v1",csrf,revision,rows],sort_keys=True,separators=(",",":"),ensure_ascii=True).encode()
    return hmac.new(key,payload,hashlib.sha256).hexdigest()

def scoped_preview(control, *, source, saved, revision, host=False):
    """Review one exception class while retaining the other active class."""
    status=control.status()
    approvals=status.get("approved_rules")
    if (status["process"]["state"]!="running" or not status.get("controls_enabled")
            or status.get("recovery_required") or not isinstance(approvals,dict)
            or revision!=status.get("policy_revision")):
        raise RuntimeError("Policy changed or unavailable")
    policy=runpy.run_path(str(Path(__file__).with_name("ips-rule-policy.py")))
    source=Path(source)
    if source.is_symlink() or source.stat().st_size>128*1024**2:
        raise ValueError("Unsafe snapshot")
    raw=source.read_text()
    rows=policy["load_reviewed_exceptions"](saved,raw)
    kind="bypass_ip" if host else "rule_ip"
    active=status.get("active_exceptions")
    if not isinstance(active,list):
        raise RuntimeError("Unknown exception state")
    scoped=[row for row in rows if row["kind"]==kind]
    if not host and any(row["state"]!="unchanged" or approvals.get(row["sid"])!=row["fingerprint"] for row in scoped):
        raise ValueError("Scoped exception requires matching reviewed approval")
    desired=[{k:v for k,v in row.items() if k!="state"} for row in scoped]
    desired.extend(row for row in active if row["kind"]!=kind)
    _,stale=policy["render_exception_policy"](raw,approvals,desired)
    if stale:
        raise RuntimeError("Rule snapshot changed")
    return active,desired

def scoped_confirm(control, *, source, saved, revision, csrf, seal, key, host=False):
    """Confirm only the exact preview; drafts edited since preview invalidate it."""
    _,desired=scoped_preview(control,source=source,saved=saved,revision=revision,host=host)
    if not isinstance(seal,str) or not secrets.compare_digest(seal.encode(),scoped_seal(key,csrf,revision,desired,host).encode()):
        raise PermissionError("Exception preview changed")
    status=control.status()
    if revision!=status.get("policy_revision"):
        raise RuntimeError("Policy changed")
    return control.apply_approvals(status["approved_rules"],expected_revision=revision,exceptions=desired)

def policy_seal(key, csrf, revision, approvals):
    payload=json.dumps(["ips-preview-v1",csrf,revision,sorted(approvals.items())],separators=(",",":")).encode()
    return hmac.new(key,payload,hashlib.sha256).hexdigest()

def preview(control, *, peer, headers, body, expected_csrf, trusted_supervisor, source):
    """Validate a batch against the exact running snapshot; never reload rules."""
    principal=runpy.run_path(str(Path(__file__).with_name("ips-ingress-auth.py")))["principal"]
    identity=principal(peer,headers,trusted_supervisor=trusted_supervisor)
    if not identity or identity.get("admin") is not True:
        raise PermissionError("Administrator required")
    if len(headers.get_all("Content-Type",[]))!=1 or headers.get_content_type()!="application/x-www-form-urlencoded":
        raise ValueError("Invalid media")
    if not isinstance(body,bytes) or not 0<len(body)<=16384:
        raise ValueError("Invalid body")
    fields=parse_qs(body.decode("utf-8"),strict_parsing=True,keep_blank_values=True,max_num_fields=52,errors="strict")
    if set(fields)!={"csrf","revision","change"} or len(fields["csrf"])!=1 or len(fields["revision"])!=1:
        raise ValueError("Invalid fields")
    if not expected_csrf or not secrets.compare_digest(fields["csrf"][0].encode(),expected_csrf.encode()):
        raise PermissionError("Invalid token")
    status=control.status()
    revision=fields["revision"][0]
    current=status.get("approved_rules")
    if status["process"]["state"]!="running" or status.get("recovery_required") or not status.get("controls_enabled") or not isinstance(current,dict) or revision!=status.get("policy_revision"):
        raise RuntimeError("Policy changed or unavailable")
    changes={}
    for value in fields["change"]:
        match=re.fullmatch(r"(add|remove):([1-9][0-9]{0,9}):([a-f0-9]{64})",value)
        if not match or int(match[2])>4294967295 or int(match[2]) in changes:
            raise ValueError("Invalid change")
        changes[int(match[2])]=(match[1],match[3])
    desired=dict(current)
    for sid,(action,fp) in changes.items():
        if action=="remove":
            if current.get(sid)!=fp:
                raise RuntimeError("Rule changed")
            desired.pop(sid)
        else:
            if sid in current:
                raise RuntimeError("Rule already approved")
            desired[sid]=fp
    if len(desired)>128:
        raise ValueError("Maximum 128 approvals")
    source=Path(source)
    if source.stat().st_size>128*1024**2:
        raise ValueError("Snapshot too large")
    policy=runpy.run_path(str(Path(__file__).with_name("ips-rule-policy.py")))["render_reviewed"]
    _,stale=policy(source.read_text(),desired)
    if stale:
        raise RuntimeError("Rule snapshot changed")
    return current,desired,revision
