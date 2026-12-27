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

def validate_exceptions(entries):
    """Validate operator-defined single-host exception records, not networks."""
    import ipaddress
    if not isinstance(entries,list) or len(entries)>128:
        raise ValueError("Invalid exception list")
    result=[]
    seen=set()
    for entry in entries:
        if not isinstance(entry,dict) or set(entry)!={"kind","ip","sid","reason"}:
            raise ValueError("Invalid exception fields")
        kind=entry["kind"]
        if kind not in ("rule_ip","bypass_ip"):
            raise ValueError("Invalid exception kind")
        value=entry["ip"]
        if not isinstance(value,str) or "%" in value or "/" in value:
            raise ValueError("Single IP address required")
        ip=ipaddress.ip_address(value)
        if ip.is_unspecified or ip.is_multicast or ip.is_loopback:
            raise ValueError("Unsupported host address")
        sid=entry["sid"]
        if kind=="rule_ip":
            if type(sid) is not int or not 1<=sid<=4294967295:
                raise ValueError("Invalid SID")
        elif sid is not None:
            raise ValueError("Bypass must not specify SID")
        reason=entry["reason"]
        if not isinstance(reason,str) or not reason.strip() or len(reason)>256 or any(ord(c)<32 for c in reason):
            raise ValueError("Reason required")
        key=(kind,str(ip),sid)
        if key in seen:
            raise ValueError("Duplicate exception")
        seen.add(key)
        result.append(dict(kind=kind,ip=str(ip),sid=sid,reason=reason.strip()))
    return result

def exception_catalog(source, entries):
    """Resolve reviewed host exceptions against the current rule snapshot.
    This is a read-only plan; no engine or network changes occur here.
    """
    entries=validate_exceptions(entries)
    wanted={entry["sid"] for entry in entries if entry["kind"]=="rule_ip"}
    found={}
    for line in source.splitlines():
        stripped=line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        ids=SID.findall(stripped)
        if len(ids)==1 and int(ids[0]) in wanted:
            sid=int(ids[0])
            if sid in found:
                raise ValueError("Duplicate exception SID in source")
            found[sid]=fingerprint(stripped)
    if wanted-set(found):
        raise ValueError("Exception SID missing from snapshot")
    return [dict(entry, fingerprint=found.get(entry["sid"])) for entry in entries]

def review_saved_exceptions(source, saved):
    """Report changed or missing rule references without silently reapproving."""
    if not isinstance(saved,list) or len(saved)>128:
        raise ValueError("Invalid saved exceptions")
    entries=[]
    for row in saved:
        if not isinstance(row,dict) or set(row)!={"kind","ip","sid","reason","fingerprint"}:
            raise ValueError("Invalid saved record")
        entries.append({k:v for k,v in row.items() if k!="fingerprint"})
    entries=validate_exceptions(entries)
    wanted={r["sid"] for r in entries if r["kind"]=="rule_ip"}
    fingerprints={}
    for line in source.splitlines():
        stripped=line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        ids=SID.findall(stripped)
        if len(ids)==1 and int(ids[0]) in wanted:
            sid=int(ids[0])
            if sid in fingerprints:
                raise ValueError("Duplicate SID in snapshot")
            fingerprints[sid]=fingerprint(stripped)
    result=[]
    for row,entry in zip(saved,entries):
        old=row["fingerprint"]
        if entry["kind"]=="bypass_ip":
            if old is not None:
                raise ValueError("Unexpected bypass fingerprint")
            state="requires_explicit_review"
        else:
            if not isinstance(old,str) or not re.fullmatch(r"[a-f0-9]{64}",old):
                raise ValueError("Invalid saved fingerprint")
            current=fingerprints.get(entry["sid"])
            state="missing" if current is None else "unchanged" if current==old else "changed"
        result.append(dict(entry,fingerprint=old,state=state))
    return result
