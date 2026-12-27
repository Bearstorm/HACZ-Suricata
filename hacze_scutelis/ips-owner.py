"""Advisory process ownership for cooperating IPS controllers on Linux."""
import fcntl
import os
import stat
from pathlib import Path

class Ownership:
    def __init__(self,path):
        self.path=Path(path)
        self.fd=None

    def acquire(self):
        if self.fd is not None:
            raise RuntimeError("Ownership already acquired")
        fd=os.open(self.path,os.O_CREAT|os.O_RDWR|os.O_CLOEXEC|os.O_NOFOLLOW,0o600)
        try:
            info=os.fstat(fd)
            if not stat.S_ISREG(info.st_mode) or info.st_uid!=os.geteuid() or info.st_mode & 0o077:
                raise RuntimeError("Unsafe ownership file")
            fcntl.flock(fd,fcntl.LOCK_EX|fcntl.LOCK_NB)
        except BaseException:
            os.close(fd)
            raise
        self.fd=fd

    def release(self):
        if self.fd is not None:
            fd,self.fd=self.fd,None
            os.close(fd)

    def __enter__(self):
        self.acquire()
        return self

    def __exit__(self,*args):
        self.release()
