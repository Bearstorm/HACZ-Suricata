"""HACZE SCUTELIS rule inventory, independent of live capture."""
import re
import hashlib
from pathlib import Path

SID = re.compile(r"(?:^|;)\s*sid\s*:\s*(\d+)\s*;")
GID = re.compile(r"(?:^|;)\s*gid\s*:\s*(\d+)\s*;")

def inventory(path):
    ids = set()
    duplicates = 0
    unparsed = 0
    active = 0
    digest = hashlib.sha256()
    size = 0
    with Path(path).open("rb") as source:
        for raw in source:
            digest.update(raw)
            size += len(raw)
            line = raw.decode("utf-8").strip()
            if not line or line.startswith("#"):
                continue
            active += 1
            options = line.partition("(")[2]
            # Ignore quoted option values, including escaped quotes.
            options = re.sub(r'"(?:\\.|[^"\\])*"', '""', options)
            sid = SID.search(options)
            gid = GID.search(options)
            if not sid:
                unparsed += 1
                continue
            identity = (int(gid.group(1)) if gid else 1, int(sid.group(1)))
            if identity in ids:
                duplicates += 1
            ids.add(identity)
    return {"active_rules": active, "unique_rule_ids": len(ids),
            "duplicate_rule_ids": duplicates, "unparsed_rules": unparsed,
            "rule_bytes": size, "sha256": digest.hexdigest()}, ids

def compare_sources(sources):
    seen = set()
    result = {}
    for name, path in sources.items():
        stats, ids = inventory(path)
        stats["overlap_with_previous_sources"] = len(ids & seen)
        stats["additional_unique_ids"] = len(ids - seen)
        result[name] = stats
        seen.update(ids)
    return result
