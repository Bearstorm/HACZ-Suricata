"""Experimental request dispatcher; deliberately not registered on a live HTTP server."""
import runpy
from pathlib import Path
HERE=Path(__file__).parent
authorize=runpy.run_path(str(HERE/"ips-http-auth.py"))["authorize"]
principal=runpy.run_path(str(HERE/"ips-ingress-auth.py"))["principal"]

def dispatch(control, *, method, peer, headers, csrf, expected_csrf, form, trusted_supervisor=False):
    identity=principal(peer,headers,trusted_supervisor=trusted_supervisor)
    action=authorize(method,peer=="172.30.32.2",identity,csrf,expected_csrf,form)
    return control.execute(action)
