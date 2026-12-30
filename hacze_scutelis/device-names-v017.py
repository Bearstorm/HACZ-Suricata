"""Local device names: typed by the administrator, known to Home Assistant or to the local DNS."""
import ipaddress
import json
import os
import socket
import tempfile
import threading
import time
from concurrent.futures import ThreadPoolExecutor, wait
from pathlib import Path

MAX_NAMES = 500
MAX_LENGTH = 40
MAX_LOOKUPS = 64
LOCAL = tuple(ipaddress.ip_network(n) for n in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "fc00::/7", "fe80::/10"))


def local_ip(value):
    """Canonical form of a home network address, otherwise None."""
    try:
        address = ipaddress.ip_address(value)
    except ValueError:
        return None
    return str(address) if any(address.version == n.version and address in n for n in LOCAL) else None


def clean(value):
    return " ".join("".join(c for c in str(value) if c.isprintable()).split())[:MAX_LENGTH]


def read(root):
    try:
        value = json.loads((Path(root) / "status/device-names.json").read_text())
        return {ip: clean(name) for ip, name in value.items() if local_ip(ip) and isinstance(name, str) and clean(name)}
    except (OSError, ValueError, TypeError, AttributeError):
        return {}


def save(root, ip, name):
    """Set one name; an empty name removes it."""
    ip = local_ip(ip)
    if ip is None:
        raise ValueError("only home network addresses can be named")
    names = read(root)
    name = clean(name)
    if name:
        if ip not in names and len(names) >= MAX_NAMES:
            raise ValueError("too many names")
        names[ip] = name
    else:
        names.pop(ip, None)
    path = Path(root) / "status/device-names.json"
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, temporary = tempfile.mkstemp(dir=path.parent, prefix=".names-")
    try:
        with os.fdopen(fd, "w") as stream:
            json.dump(names, stream)
        os.replace(temporary, path)
    finally:
        if os.path.exists(temporary):
            os.unlink(temporary)


def reverse_dns(ip):
    try:
        name = socket.gethostbyaddr(ip)[0]
    except (OSError, UnicodeError):
        return None
    name = clean(name.split(".")[0])
    # Some resolvers answer with the address itself.
    return None if not name or local_ip(name) or name.replace("-", "").isdigit() else name


def from_states(states):
    """IP to friendly name for device trackers that report an address (router integrations)."""
    found = {}
    for state in states if isinstance(states, list) else []:
        if not isinstance(state, dict) or not str(state.get("entity_id", "")).startswith("device_tracker."):
            continue
        attributes = state.get("attributes")
        if not isinstance(attributes, dict):
            continue
        ip = local_ip(str(attributes.get("ip") or attributes.get("ip_address") or ""))
        name = clean(attributes.get("friendly_name") or attributes.get("host_name") or "")
        if ip and name:
            found[ip] = name
    return found


class Names:
    """Caches automatic names so a page never waits long for a slow router or Home Assistant."""

    def __init__(self, states=None, dns=reverse_dns, budget=1.0, inventory=None, hosts=None):
        self.states, self.dns, self.budget, self.inventory = states, dns, budget, inventory
        self.hosts = hosts
        self.home, self.home_expires = {}, 0
        self.cache, self.pending = {}, {}
        self.lock = threading.Lock()
        self.pool = ThreadPoolExecutor(max_workers=8)

    def _done(self, ip, future):
        name = None if future.cancelled() or future.exception() else future.result()
        with self.lock:
            self.cache[ip] = (name, time.monotonic() + (3600 if name else 600))
            self.pending.pop(ip, None)

    def lookup(self, root, addresses):
        now = time.monotonic()
        if self.states and now >= self.home_expires:
            self.home_expires = now + 300
            try:
                self.home = from_states(self.states())
            except Exception:  # names are optional; the alert list must still open
                self.home = {}
        typed = read(root)
        scanned = self.inventory(root) if self.inventory else {}
        hosts = self.hosts(root) if self.hosts else {}
        wanted = [ip for ip in dict.fromkeys(addresses) if ip and local_ip(ip) == ip]
        futures = []
        for ip in wanted:
            if ip in typed or ip in scanned or ip in self.home or ip in hosts:
                continue
            with self.lock:
                if ip in self.cache and self.cache[ip][1] > now:
                    continue
                future = self.pending.get(ip)
                if future is None and len(self.pending) < MAX_LOOKUPS:
                    future = self.pending[ip] = self.pool.submit(self.dns, ip)
                    new = True
                else:
                    new = False
            if future is not None:
                if new:
                    future.add_done_callback(lambda done, ip=ip: self._done(ip, done))
                futures.append(future)
        if futures:
            wait(futures, timeout=self.budget)
        result = {}
        for ip in wanted:
            cached = self.cache.get(ip)
            future = self.pending.get(ip)
            automatic = cached[0] if cached else None
            if automatic is None and future is not None and future.done() and not future.exception():
                automatic = future.result()
            name = typed.get(ip) or scanned.get(ip) or self.home.get(ip) or hosts.get(ip) or automatic
            if name:
                result[ip] = name
        return result
