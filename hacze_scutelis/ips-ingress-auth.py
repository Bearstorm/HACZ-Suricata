"""Ingress principal adapter for the experimental IPS authorization boundary.
Only use with a Supervisor version verified to replace remote-user headers.
Do not trust forwarded addresses, browser identity or display names.
"""
import re

def principal(peer, headers, *, trusted_supervisor=False):
    if trusted_supervisor is not True or peer!="172.30.32.2":
        return None
    ids=headers.get_all("X-Remote-User-Id",[])
    groups=headers.get_all("X-Remote-User-Groups",[])
    if len(ids)!=1 or len(groups)!=1:
        return None
    if not re.fullmatch(r"[a-f0-9]{32}",ids[0]):
        return None
    names=groups[0].split(",")
    if not all(re.fullmatch(r"[a-zA-Z0-9_-]+",name.strip()) for name in names):
        return None
    return {"verified":True,"id":ids[0],"admin":"system-admin" in [name.strip() for name in names]}
