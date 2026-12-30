"""One question to Home Assistant over its WebSocket API, for what the REST API does not offer. Standard library only."""
import base64
import hashlib
import json
import os
import struct
import time

MAX_MESSAGE = 8 * 1024 ** 2
GUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"


class _Link:
    def __init__(self, sock, seconds):
        self.sock, self.until, self.buffer = sock, time.monotonic() + seconds, b""

    def _more(self):
        left = self.until - time.monotonic()
        if left <= 0:
            raise OSError("timeout")
        self.sock.settimeout(left)
        data = self.sock.recv(65536)
        if not data:
            raise OSError("closed")
        self.buffer += data

    def exactly(self, size):
        while len(self.buffer) < size:
            self._more()
        data, self.buffer = self.buffer[:size], self.buffer[size:]
        return data

    def header(self):
        while b"\r\n\r\n" not in self.buffer:
            if len(self.buffer) > 16384:
                raise OSError("header too long")
            self._more()
        data, self.buffer = self.buffer.split(b"\r\n\r\n", 1)
        return data.decode("latin-1")

    def write(self, payload, code=1):
        size, mask = len(payload), os.urandom(4)
        head = bytes([0x80 | code]) + (bytes([0x80 | size]) if size < 126 else
                                       b"\xfe" + struct.pack(">H", size) if size < 65536 else b"\xff" + struct.pack(">Q", size))
        self.sock.sendall(head + mask + bytes(b ^ mask[i % 4] for i, b in enumerate(payload)))

    def message(self):
        whole = b""
        while True:
            first, second = self.exactly(2)
            size = second & 0x7F
            if size == 126:
                size = struct.unpack(">H", self.exactly(2))[0]
            elif size == 127:
                size = struct.unpack(">Q", self.exactly(8))[0]
            if second & 0x80 or size + len(whole) > MAX_MESSAGE:
                raise OSError("invalid frame")
            data, code = self.exactly(size), first & 0x0F
            if code == 9:
                self.write(data, 10)
            elif code == 8:
                raise OSError("closed")
            elif code in (0, 1, 2):
                whole += data
                if first & 0x80:
                    return json.loads(whole)


def ask(connect, token, command, event=False, seconds=6):
    """The result of a command, or its first event. None when Home Assistant does not answer or does not know it."""
    sock = None
    try:
        sock = connect()
        link = _Link(sock, seconds)
        key = base64.b64encode(os.urandom(16)).decode()
        sock.sendall(("GET /core/websocket HTTP/1.1\r\nHost: supervisor\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n"
                      "Sec-WebSocket-Key: " + key + "\r\nSec-WebSocket-Version: 13\r\n\r\n").encode())
        head = link.header()
        expected = base64.b64encode(hashlib.sha1((key + GUID).encode()).digest()).decode()
        if head.split(" ", 2)[1:2] != ["101"] or expected not in head:
            return None
        if link.message().get("type") != "auth_required":
            return None
        link.write(json.dumps({"type": "auth", "access_token": token}).encode())
        if link.message().get("type") != "auth_ok":
            return None
        link.write(json.dumps({"id": 1, "type": command}).encode())
        while True:
            answer = link.message()
            for part in answer if isinstance(answer, list) else [answer]:
                if part.get("id") != 1:
                    continue
                if part.get("type") == "result" and (not event or part.get("success") is not True):
                    return part.get("result") if part.get("success") is True else None
                if part.get("type") == "event":
                    return part.get("event")
    except (OSError, ValueError, AttributeError, IndexError, TypeError):
        return None
    finally:
        if sock is not None:
            sock.close()
