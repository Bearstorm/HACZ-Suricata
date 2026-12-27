"""Experimental HTTP adapter; no listening socket or production route is created here."""
from urllib.parse import parse_qs
import runpy
from pathlib import Path
dispatch=runpy.run_path(str(Path(__file__).with_name("ips-http-dispatch.py")))["dispatch"]
def handle(control, *, method, peer, headers, body, expected_csrf, trusted_supervisor=False):
    if method!="POST":
        return 405
    if headers.get_content_type()!="application/x-www-form-urlencoded":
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
    except OSError:
        return 503
