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

def save_reviewed_exceptions(path, source, entries):
    """Persist reviewed drafts atomically; this does not change active rules."""
    import json
    import os
    import tempfile
    from pathlib import Path
    records=exception_catalog(source,entries)
    path=Path(path)
    path.parent.mkdir(mode=0o700,parents=True,exist_ok=True)
    fd,tmp=tempfile.mkstemp(prefix=".exceptions-",dir=path.parent)
    try:
        with os.fdopen(fd,"w",encoding="utf-8") as out:
            json.dump(records,out,ensure_ascii=True,separators=(",",":"))
            out.flush()
            os.fsync(out.fileno())
        os.replace(tmp,path)
    finally:
        if os.path.exists(tmp):
            os.unlink(tmp)
    return records

def load_reviewed_exceptions(path, source):
    """Return saved drafts and their review status, never activate them."""
    import json
    import os
    import stat
    try:
        fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
    except FileNotFoundError:
        return []
    with os.fdopen(fd,"r",encoding="utf-8") as handle:
        info=os.fstat(handle.fileno())
        if not stat.S_ISREG(info.st_mode) or info.st_size>262144:
            raise ValueError("Invalid exception file")
        raw=handle.read(262145)
        if len(raw)>262144:
            raise ValueError("Invalid exception file size")
    return review_saved_exceptions(source,json.loads(raw))

def remove_saved_exception(path, source, kind, ip, sid):
    """Remove a draft without reapproving any other saved fingerprint."""
    import ipaddress
    import json
    import os
    import tempfile
    from pathlib import Path
    path=Path(path)
    rows=load_reviewed_exceptions(path,source)
    key=(kind,str(ipaddress.ip_address(ip)),sid)
    retained=[{k:v for k,v in row.items() if k!="state"} for row in rows
              if (row["kind"],row["ip"],row["sid"])!=key]
    if len(retained)==len(rows):
        raise ValueError("Exception not found")
    fd,tmp=tempfile.mkstemp(prefix=".exceptions-",dir=path.parent)
    try:
        with os.fdopen(fd,"w",encoding="utf-8") as out:
            json.dump(retained,out,ensure_ascii=True,separators=(",",":"))
            out.flush()
            os.fsync(out.fileno())
        os.replace(tmp,path)
    finally:
        if os.path.exists(tmp):
            os.unlink(tmp)
    return review_saved_exceptions(source,retained)

def add_saved_exception(path, source, entry):
    """Add one reviewed draft, retaining original fingerprints of other drafts."""
    import json
    import os
    import tempfile
    from pathlib import Path
    path=Path(path)
    existing=load_reviewed_exceptions(path,source)
    records=[{k:v for k,v in row.items() if k!="state"} for row in existing]
    records.extend(exception_catalog(source,[entry]))
    reviewed=review_saved_exceptions(source,records)
    path.parent.mkdir(mode=0o700,parents=True,exist_ok=True)
    fd,tmp=tempfile.mkstemp(prefix=".exceptions-",dir=path.parent)
    try:
        with os.fdopen(fd,"w",encoding="utf-8") as out:
            json.dump(records,out,ensure_ascii=True,separators=(",",":"))
            out.flush()
            os.fsync(out.fileno())
        os.replace(tmp,path)
    finally:
        if os.path.exists(tmp):
            os.unlink(tmp)
    return reviewed

def saved_approval_status(source, approvals):
    """Report exact reviewed approvals independently of active engine state."""
    rendered,stale=render_reviewed(source,approvals)
    stale=set(stale)
    return [{"sid":sid,"fingerprint":fp,"state":"review_required" if sid in stale else "unchanged"}
            for sid,fp in sorted(approvals.items())]

def save_approval_draft(path, source, approvals):
    """Save an explicit reviewed policy for later review, never auto-activate."""
    import json
    import os
    import tempfile
    from pathlib import Path
    if not isinstance(approvals,dict) or len(approvals)>128:
        raise ValueError("Invalid approval count")
    rows=saved_approval_status(source,approvals)
    if any(row["state"]!="unchanged" for row in rows):
        raise ValueError("Changed rules require review")
    path=Path(path)
    path.parent.mkdir(mode=0o700,parents=True,exist_ok=True)
    fd,tmp=tempfile.mkstemp(prefix=".approvals-",dir=path.parent)
    try:
        with os.fdopen(fd,"w",encoding="utf-8") as out:
            json.dump([[row["sid"],row["fingerprint"]] for row in rows],out,separators=(",",":"))
            out.flush()
            os.fsync(out.fileno())
        os.replace(tmp,path)
        directory=os.open(path.parent,os.O_RDONLY|os.O_DIRECTORY)
        try:
            os.fsync(directory)
        finally:
            os.close(directory)
    finally:
        if os.path.exists(tmp):
            os.unlink(tmp)
    return rows

def load_approval_draft(path, source):
    import json
    import os
    import stat
    try:
        fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
    except FileNotFoundError:
        return []
    with os.fdopen(fd,"r",encoding="utf-8") as handle:
        info=os.fstat(handle.fileno())
        if not stat.S_ISREG(info.st_mode) or info.st_size>32768:
            raise ValueError("Invalid approval file")
        raw=handle.read(32769)
    if len(raw)>32768:
        raise ValueError("Invalid approval size")
    rows=json.loads(raw)
    if not isinstance(rows,list) or len(rows)>128:
        raise ValueError("Invalid approval records")
    approvals={}
    for row in rows:
        if not isinstance(row,list) or len(row)!=2 or type(row[0]) is not int or not 1<=row[0]<=4294967295 or row[0] in approvals:
            raise ValueError("Invalid approval record")
        approvals[row[0]]=row[1]
    return saved_approval_status(source,approvals)

def host_alerts(fields, options, hosts, sid, used):
    """Split the two endpoint cases without duplicating alerts for host-to-host traffic."""
    if fields[1] not in ("tcp","udp","icmp","icmpv6","ip"):
        raise ValueError("Unsupported protocol for host exemption")
    # Reject syntax we cannot safely duplicate (state writes, thresholds, gid,
    # suppression, embedded separators, etc.). Suricata also validates the result.
    parts=options.rstrip()[:-1].split(";")
    if parts.pop().strip() or any("\\" in part or part.count('"') not in (0,2) for part in parts):
        raise ValueError("Unsupported host rule syntax")
    allowed={"msg","content","flow","nocase","depth","offset","distance","within",
             "itype","icode","dsize","classtype","priority","rev","sid","reference","metadata"}
    keys=[part.partition(":")[0].strip() for part in parts]
    if set(keys)-allowed or keys.count("sid")!=1 or keys.count("msg")>1:
        raise ValueError("Unsupported host rule option")
    idx=keys.index("sid")
    if not re.fullmatch(r"\s*sid\s*:\s*"+str(sid)+r"\s*",parts[idx]):
        raise ValueError("Ambiguous SID")
    if "msg" in keys:
        m=keys.index("msg")
        match=re.fullmatch(r'\s*msg\s*:\s*"([^"]*)"\s*',parts[m])
        if not match:
            raise ValueError("Unsupported message")
        parts[m]='msg:"HACZE SCUTELIS SID '+str(sid)+' - '+match[1]+'"'
    else:
        parts.append('msg:"HACZE SCUTELIS SID '+str(sid)+'"')
    include="["+",".join(sorted(hosts))+"]"
    exclude="["+",".join("!"+ip for ip in sorted(hosts))+"]"
    for direction,(src,dst) in enumerate(((include,"any"),(exclude,include))):
        # Stable private SIDs. A collision with any feed or generated SID aborts.
        import hashlib
        digest=hashlib.sha256(f"hacze-scutelis-host-v1:{sid}:{direction}".encode()).hexdigest()
        generated=3000000000+int(digest[:8],16)%1000000000
        if generated in used:
            raise ValueError("Generated SID collision")
        used.add(generated)
        parts[idx]="sid:"+str(generated)
        header=["alert",fields[1],src,fields[3],"->",dst,fields[6]]
        yield " ".join(header)+" ("+";".join(parts)+";)"

def render_exception_policy(source, approvals, saved):
    """Compile explicit reviewed exceptions for candidate validation.
    Scoped exceptions currently support only unambiguous any/any IP headers.
    Never silently broaden an unsupported header or use a pass rule for a SID.
    """
    rows=review_saved_exceptions(source,saved)
    if any(row["kind"]=="rule_ip" and row["state"]!="unchanged" for row in rows):
        raise ValueError("Exception rule requires review")
    rendered,stale=render_reviewed(source,approvals)
    hosts={row["ip"] for row in rows if row["kind"]=="bypass_ip"}
    if hosts and (not approvals or stale):
        raise ValueError("Current reviewed approvals required")
    used={int(sid) for sid in SID.findall(rendered)} if hosts else set()
    scoped={}
    for row in rows:
        if row["kind"]=="rule_ip":
            if approvals.get(row["sid"])!=row["fingerprint"]:
                raise ValueError("Exception requires a matching approval")
            scoped.setdefault(row["sid"],set()).add(row["ip"])
    result=[]
    for line in rendered.splitlines():
        ids=SID.findall(line)
        if not re.match(r"^drop\s+",line) or len(ids)!=1 or (not hosts and int(ids[0]) not in scoped):
            result.append(line)
            continue
        header,sep,options=line.partition("(")
        fields=header.split()
        if not sep or len(fields)!=7 or fields[2]!="any" or fields[5]!="any" or fields[4]!="->":
            raise ValueError("Scoped exception requires a supported directional any/any header")
        sid=int(ids[0])
        if hosts:
            result.extend(host_alerts(fields,options,hosts,sid,used))
        excluded="["+",".join("!"+ip for ip in sorted(hosts | scoped.get(sid,set())))+"]"
        fields[2]=excluded
        fields[5]=excluded
        result.append(" ".join(fields)+" ("+options)
    return "\n".join(result)+"\n",stale
