import errno, math, sys, time
from collections import Counter
from fuse import FUSE, FuseOSError, fuse_get_context
from ransomguard import RansomGuard

def entropy(data):
    n = len(data)
    return -sum(c / n * math.log2(c / n) for c in Counter(data).values())

class Detector(RansomGuard):
    def __init__(self, root, backups):
        super().__init__(root, backups)
        self.recent = {}      # pid -> {file: time}
        self.blocked = set()

    def check(self):
        pid = fuse_get_context()[2]
        if pid in self.blocked:
            raise FuseOSError(errno.EPERM)
        return pid

    def write(self, path, data, offset, fh):
        pid = self.check()
        if len(data) >= 256 and entropy(data) > 7.0:
            now = time.time()
            files = self.recent.setdefault(pid, {})
            files[path] = now
            self.recent[pid] = {f: t for f, t in files.items() if now - t < 10}
            if len(self.recent[pid]) > 5:
                self.blocked.add(pid)
                print(f"ALERT: blocked process {pid}", flush=True)
                raise FuseOSError(errno.EPERM)
        return super().write(path, data, offset, fh)

    def truncate(self, path, length, fh=None):
        self.check()
        super().truncate(path, length, fh)

    def unlink(self, path):
        self.check()
        super().unlink(path)

    def rename(self, old, new):
        self.check()
        super().rename(old, new)

if __name__ == "__main__":
    store, mount, backups = sys.argv[1:4]
    FUSE(Detector(store, backups), mount, foreground=True, nothreads=True)
