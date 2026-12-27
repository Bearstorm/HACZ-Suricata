import re

RULE = re.compile(r"^(alert|drop|reject|rejectsrc|rejectdst|rejectboth|pass)\s+")
SID = re.compile(r"(?:\(|;)\s*sid\s*:\s*(\d+)\s*;")

def render(source, approved_sids):
    approved = set(approved_sids)
    if any(type(s) is not int or s <= 0 for s in approved):
        raise ValueError("Invalid SID")
    seen = set()
    result = []
    for line in source.splitlines():
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            result.append(line)
            continue
        match = RULE.match(stripped)
        ids = SID.findall(stripped)
        if not match or len(ids) != 1 or not stripped.endswith(")"):
            raise ValueError("Unsupported rule format")
        sid = int(ids[0])
        if sid in seen:
            raise ValueError("Duplicate SID")
        seen.add(sid)
        action = match.group(1)
        if action == "pass":
            raise ValueError("Pass rules require separate policy review")
        action = "drop" if sid in approved else "alert"
        result.append(action + stripped[match.end(1):])
    if not approved <= seen:
        raise ValueError("Approved SID not present")
    return "\n".join(result) + "\n"

def fingerprint(rule):
    import hashlib
    return hashlib.sha256(rule.strip().encode("utf-8")).hexdigest()

def render_reviewed(source, approvals):
    """Only exact reviewed rule text may be promoted to drop."""
    if not isinstance(approvals, dict):
        raise ValueError("Approval mapping required")
    if any(type(s) is not int or s <= 0 or not isinstance(h,str) or not re.fullmatch(r"[0-9a-f]{64}",h) for s,h in approvals.items()):
        raise ValueError("Invalid reviewed approval")
    matched=set()
    for line in source.splitlines():
        stripped=line.strip()
        if not stripped or stripped.startswith("#"): continue
        ids=SID.findall(stripped)
        if len(ids)==1:
            sid=int(ids[0])
            if sid in approvals and fingerprint(stripped)==approvals[sid]:
                matched.add(sid)
    return render(source,matched), sorted(set(approvals)-matched)

def catalog(source, query="", limit=50):
    """Bounded read-only search over the exact running rule snapshot."""
    if not isinstance(query,str) or len(query)>128 or type(limit) is not int or not 1<=limit<=100:
        raise ValueError("Invalid search")
    result=[]
    needle=query.casefold()
    for line in source.splitlines():
        stripped=line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        ids=SID.findall(stripped)
        if len(ids)!=1 or not RULE.match(stripped):
            continue
        if needle and needle not in stripped.casefold():
            continue
        sid=int(ids[0])
        if not 1<=sid<=4294967295:
            continue
        result.append({"sid":sid,"fingerprint":fingerprint(stripped),"rule":stripped})
        if len(result)>=limit:
            break
    return result
