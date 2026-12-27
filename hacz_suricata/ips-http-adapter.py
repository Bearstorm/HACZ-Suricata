"""Experimental HTTP adapter; no listening socket or production route is created here."""
from urllib.parse import parse_qs
import runpy
import secrets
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

def handle_approvals(control, *, method, peer, headers, body, expected_csrf, trusted_supervisor=False, require_revision=False):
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
        fields=parse_qs(body.decode("utf-8"),strict_parsing=True,keep_blank_values=True,max_num_fields=131,errors="strict")
        if set(fields)-{"csrf","confirm","rule","revision"} or len(fields.get("csrf",[]))!=1 or fields.get("confirm")!=["apply"]:
            return 400
        if not isinstance(expected_csrf,str) or not expected_csrf or not secrets.compare_digest(fields["csrf"][0].encode(),expected_csrf.encode()):
            return 403
        approvals={}
        for value in fields.get("rule",[]):
            match=re.fullmatch(r"([1-9][0-9]{0,9}):([a-f0-9]{64})",value)
            if not match or int(match[1])>4294967295 or int(match[1]) in approvals:
                return 400
            approvals[int(match[1])]=match[2]
        revision=fields.get("revision",[])
        if require_revision or revision:
            if len(revision)!=1 or not re.fullmatch(r"[a-f0-9]{32}",revision[0]):
                return 400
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
