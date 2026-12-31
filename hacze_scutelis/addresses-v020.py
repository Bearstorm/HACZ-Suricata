"""Which device had which address and when. Routers hand addresses out again, so an address alone names nobody."""
import bisect
import json
import os
import re
import time
from pathlib import Path

MAC = re.compile(r"[0-9a-f]{2}(:[0-9a-f]{2}){5}\Z")
UNKNOWN = "?"  # the address is followed now, but nobody knows who had it then
MAX_SPANS = 50
MAX_ADDRESSES = 1024
SAVE_EVERY = 600
# A device is noticed shortly after it starts to talk; its first packets already belong to it.
NOTICED_WITHIN = 60


def path_of(root):
    return Path(root) / "status/address-history.json"


def load(root):
    """{address: [[hardware address, from, until], ...]}, oldest first."""
    try:
        value = json.loads(path_of(root).read_text())
        return {ip: [s for s in spans if isinstance(s, list) and len(s) == 3 and isinstance(s[0], str) and MAC.match(s[0])
                     and type(s[1]) is int and type(s[2]) is int]
                for ip, spans in value.items() if isinstance(spans, list)}
    except (OSError, ValueError, AttributeError):
        return {}


class History:
    def __init__(self, root):
        self.data = {ip: spans for ip, spans in load(root).items() if spans}
        self.parts = {}

    def __contains__(self, ip):
        return ip in self.data

    def current(self, ip):
        spans = self.data.get(ip)
        return spans[-1][0] if spans else None

    def segments(self, ip):
        """([start, ...], [holder, ...]); every part lasts until the next start and the last one until now."""
        if ip not in self.parts:
            starts, holders = [0], [UNKNOWN]
            until = 0
            for mac, begin, end in self.data.get(ip, []):
                if starts[-1] >= begin:  # no gap before this one
                    begin = starts[-1]
                    starts.pop()
                    holders.pop()
                starts.append(begin)
                holders.append(mac)
                until = max(end + 1, begin + 1)
                starts.append(until)
                holders.append(UNKNOWN)
            if len(starts) > 1:  # the newest holder still has it
                starts.pop()
                holders.pop()
            self.parts[ip] = starts, holders
        return self.parts[ip]

    def who(self, ip, when):
        """Hardware address, UNKNOWN, or None for an address that is not followed (then only the address counts)."""
        if ip not in self.data:
            return None
        starts, holders = self.segments(ip)
        return holders[max(0, bisect.bisect_right(starts, when) - 1)]


class Observer:
    """Keeps the history from the neighbours this computer talks to. Sends nothing."""

    def __init__(self, clock=time.time):
        self.clock, self.seen, self.saved = clock, {}, 0

    def observe(self, root, found, own=None):
        """found: {address: hardware address}. Returns [(address, hardware address, first holder ever)] of what changed."""
        now, data, changed = int(self.clock()), load(root), []
        for ip, mac in found.items():
            spans = data.setdefault(ip, [])
            if spans and spans[-1][0] == mac:
                spans[-1][2] = max(now, spans[-1][2])
            else:
                begin = max(0, now - NOTICED_WITHIN)
                if spans:
                    spans[-1][2] = max(spans[-1][2], self.seen.get(ip, 0))
                    begin = max(begin, spans[-1][2] + 1)
                elif ip == own:  # our own address does not come from a guess
                    begin = 0
                spans.append([mac, begin, max(now, begin)])
                changed.append((ip, mac, len(spans) == 1))
            data[ip] = spans[-MAX_SPANS:]
            self.seen[ip] = now
        if len(data) > MAX_ADDRESSES:
            data = dict(sorted(data.items(), key=lambda item: item[1][-1][2] if item[1] else 0)[-MAX_ADDRESSES:])
        if changed or (found and not 0 <= now - self.saved < SAVE_EVERY):
            path = path_of(root)
            path.parent.mkdir(parents=True, exist_ok=True)
            temporary = path.with_suffix(".tmp")
            temporary.write_text(json.dumps(data))
            os.replace(temporary, path)
            self.saved = now
        return changed
