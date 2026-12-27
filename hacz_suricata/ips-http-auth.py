"""Offline HTTP action authorization boundary. No routes are registered.
The caller must supply a verified principal from a trusted authentication layer.
Ingress network membership and a CSRF token alone are not authorization.
"""
import secrets

def authorize(method, peer_trusted, principal, csrf, expected_csrf, form):
    if method!="POST" or peer_trusted is not True:
        raise PermissionError("Forbidden")
    if not isinstance(principal,dict) or principal.get("verified") is not True or principal.get("admin") is not True:
        raise PermissionError("Forbidden")
    if not isinstance(principal.get("id"),str) or not principal["id"].strip():
        raise PermissionError("Forbidden")
    if not isinstance(csrf,str) or not isinstance(expected_csrf,str) or not expected_csrf or not secrets.compare_digest(csrf.encode("utf-8"),expected_csrf.encode("utf-8")):
        raise PermissionError("Forbidden")
    if not isinstance(form,dict) or set(form)!={"action","confirm"}:
        raise ValueError("Invalid fields")
    action=form["action"]
    if not isinstance(action,str) or action not in ("start","stop","deactivate","acknowledge") or form["confirm"]!=action:
        raise ValueError("Invalid action confirmation")
    return action
