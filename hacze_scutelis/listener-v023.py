"""Hears devices introduce themselves to the whole network (ARP). Only listens; sends nothing and reads no content."""
import ipaddress
import socket
import struct
import threading
import time

ETH_P_ARP = 0x0806
KEEP = 600        # seconds a heard device counts as present
MAX_HEARD = 512
RETRY = 60


def introduction(frame):
    """(address, hardware address) of the sender of an ARP message, or None."""
    if len(frame) < 42 or frame[12:14] != b"\x08\x06":
        return None
    kind, protocol, hardware_size, address_size, operation = struct.unpack("!HHBBH", frame[14:22])
    sender = frame[22:28]
    # The sender in the message has to be the sender of the frame; group addresses are nobody.
    if (kind, protocol, hardware_size, address_size) != (1, 0x0800, 6, 4) or operation not in (1, 2) or sender != frame[6:12] or sender[0] & 1 or not any(sender):
        return None
    address = socket.inet_ntoa(frame[28:32])
    return None if address == "0.0.0.0" else (address, ":".join("%02x" % b for b in sender))


def open_socket(interface):
    heard = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(ETH_P_ARP))
    heard.bind((interface, 0))
    heard.settimeout(5)
    return heard


class Listener:
    def __init__(self, network, opener=open_socket, clock=time.time):
        """network: function returning {"interface", "network", "address"} of the home network."""
        self.network, self.opener, self.clock = network, opener, clock
        self.lock, self.found, self.active = threading.Lock(), {}, False

    def accept(self, frame, network):
        who = introduction(frame)
        if not who or who[0] == network.get("address") or ipaddress.ip_address(who[0]) not in ipaddress.ip_network(network["network"]):
            return False
        with self.lock:
            self.found.pop(who[0], None)
            self.found[who[0]] = who[1], self.clock()
            while len(self.found) > MAX_HEARD:
                self.found.pop(next(iter(self.found)))
        return True

    def heard(self):
        """{address: hardware address} of devices heard in the last minutes."""
        now = self.clock()
        with self.lock:
            return {ip: mac for ip, (mac, at) in self.found.items() if 0 <= now - at < KEEP}

    def run(self, stop=lambda: False, pause=time.sleep):
        while not stop():
            source = None
            try:
                network = self.network()
                source = self.opener(network["interface"])
                until = self.clock() + 600  # the network can change; look again now and then
                self.active = True
                while not stop() and self.clock() < until:
                    try:
                        self.accept(source.recv(2048), network)
                    except TimeoutError:
                        continue
            except (OSError, ValueError, KeyError):  # no permission or no network: scanning still works
                self.active = False
                pause(RETRY)
            finally:
                if source is not None:
                    source.close()
        self.active = False

    def start(self):
        threading.Thread(target=self.run, daemon=True).start()
