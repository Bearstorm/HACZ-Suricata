"""The small WebSocket client against a local server that speaks the Home Assistant protocol."""
import base64
import hashlib
import json
import runpy
import socket
import struct
import threading
from pathlib import Path

m = runpy.run_path(str(Path(__file__).with_name("home-socket-v020.py")))


def serve(sock, answers, accept=True, token="secret"):
    stream = sock.makefile("rb")
    key = ""
    while (line := stream.readline().strip()):
        if line.lower().startswith(b"sec-websocket-key:"):
            key = line.split(b":", 1)[1].strip().decode()
    good = base64.b64encode(hashlib.sha1((key + m["GUID"]).encode()).digest()).decode()
    sock.sendall(("HTTP/1.1 101 Switching Protocols\r\nSec-WebSocket-Accept: " + (good if accept else "x") + "\r\n\r\n").encode())

    def send(value, code=1, last=True):
        data = value if isinstance(value, bytes) else json.dumps(value).encode()
        size = bytes([len(data)]) if len(data) < 126 else b"\x7e" + struct.pack(">H", len(data)) if len(data) < 65536 else b"\x7f" + struct.pack(">Q", len(data))
        sock.sendall(bytes([(0x80 if last else 0) | code]) + size + data)

    def read():
        first, second = stream.read(2)
        size = second & 0x7F
        size = struct.unpack(">H", stream.read(2))[0] if size == 126 else size
        mask = stream.read(4)
        return bytes(b ^ mask[i % 4] for i, b in enumerate(stream.read(size)))

    try:
        send({"type": "auth_required"})
        if json.loads(read())["access_token"] != token:
            return send({"type": "auth_invalid"})
        send({"type": "auth_ok"})
        command = json.loads(read())
        send(b"hi", 9)
        assert read() == b"hi", "a ping is answered"
        for answer in answers(command):
            if isinstance(answer, tuple):
                half = json.dumps(answer[0]).encode()
                send(half[:9], 1, False)
                send(half[9:], 0)
            else:
                send(answer)
    except (OSError, ValueError):
        pass


def ask(answers, command="x/get", token="secret", accept=True, **more):
    ours, theirs = socket.socketpair()
    threading.Thread(target=serve, args=(theirs, answers, accept), daemon=True).start()
    return m["ask"](lambda: ours, token, command, **more)


assert ask(lambda c: [{"id": c["id"], "type": "result", "success": True, "result": [c["type"]]}]) == ["x/get"]
big = {"add": [{"hostname": "x" * 90000}]}
ok = {"id": 1, "type": "result", "success": True, "result": None}
assert ask(lambda c: [ok, {"id": 1, "type": "event", "event": big}], event=True) == big
assert ask(lambda c: [ok, ({"id": 1, "type": "event", "event": {"a": 1}},)], event=True) == {"a": 1}, "a message in two frames"
assert ask(lambda c: [{"id": 1, "type": "result", "success": False, "error": {}}], event=True) is None, "older Home Assistant"
assert ask(lambda c: [], token="wrong") is None
assert ask(lambda c: [], accept=False) is None
assert ask(lambda c: [], seconds=0.3) is None, "no answer"


def broken():
    raise OSError("no socket")


assert m["ask"](broken, "t", "x") is None
print("HACZE SCUTELIS HOME SOCKET TESTS PASSED")
