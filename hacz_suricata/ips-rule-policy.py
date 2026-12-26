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
