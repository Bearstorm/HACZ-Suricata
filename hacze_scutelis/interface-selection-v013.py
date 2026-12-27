"""Persistent interface selection; never changes capture authorization."""
import os
import tempfile
from pathlib import Path

class Selection:
    def __init__(self, path, default="auto"):
        self.path = Path(path)
        self.default = default

    def read(self):
        try:
            return self.path.read_text().strip()
        except OSError:
            return self.default

    def choices(self, cards):
        return ["auto", *sorted(set(cards))]

    def save(self, value, cards):
        if value not in self.choices(cards):
            return False
        self.path.parent.mkdir(parents=True, exist_ok=True)
        fd, tmp = tempfile.mkstemp(dir=self.path.parent, prefix=".interface-")
        try:
            with os.fdopen(fd, "w") as f:
                f.write(value + "\n")
                f.flush()
                os.fsync(f.fileno())
            os.replace(tmp, self.path)
        finally:
            if os.path.exists(tmp):
                os.unlink(tmp)
        return True
