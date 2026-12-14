import os, shutil, sys, time
from fuse import FUSE
from passthrough import Passthrough

class RansomGuard(Passthrough):
    def __init__(self, root, backups):
        super().__init__(root)
        self.backups = os.path.realpath(backups)
        self.saved = set()   # open files already backed up

    def backup(self, path):
        src = self._p(path)
        # skip missing and empty files
        if not os.path.isfile(src) or os.path.getsize(src) == 0:
            return
        dst = os.path.join(self.backups, str(time.time_ns()), path.lstrip("/"))
        os.makedirs(os.path.dirname(dst), exist_ok=True)
        shutil.copy2(src, dst)

    def unlink(self, path):
        self.backup(path)
        super().unlink(path)

    def rename(self, old, new):
        self.backup(old)
        self.backup(new)
        super().rename(old, new)

    def truncate(self, path, length, fh=None):
        self.backup(path)
        super().truncate(path, length, fh)

    def write(self, path, data, offset, fh):
        if fh not in self.saved:
            self.backup(path)
            self.saved.add(fh)
        return super().write(path, data, offset, fh)

    def release(self, path, fh):
        self.saved.discard(fh)
        super().release(path, fh)

if __name__ == "__main__":
    store, mount, backups = sys.argv[1:4]
    FUSE(RansomGuard(store, backups), mount, foreground=True, nothreads=True)
