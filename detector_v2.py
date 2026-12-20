"""RansomGuard detector v2.

Improvements over detector.py:
1. Entropy JUMP: a write is suspicious when it replaces low-randomness data
   (text, documents) with high-randomness data. This also catches lower-entropy
   output such as base64, and ignores writes to NEW files (copying photos,
   compressing files), which removes the false alarms seen with v1.
2. Longer time window (30 s) to catch slow attacks.
3. Grouping by parent process, to catch attacks spread over many child processes.
"""
import errno, math, sys, time
from collections import Counter
from fuse import FUSE, FuseOSError, fuse_get_context
from ransomguard import RansomGuard

WINDOW = 30          # seconds
MAX_FILES = 5        # block when more than this many files are hit
MIN_NEW = 5.5        # new data must be at least this random (bits per byte)
MIN_JUMP = 2.0       # and at least this much more random than the old data
SHELLS = {"bash", "sh", "dash", "zsh", "fish", "sudo", "su", "login",
          "systemd", "init", "sshd", "tmux", "screen"}


def entropy(data):
    n = len(data)
    if n == 0:
        return 0.0
    return -sum(c / n * math.log2(c / n) for c in Counter(data).values())


def parent_of(pid):
    """Parent process ID, or None if unknown or the parent is a shell/system process."""
    try:
        with open("/proc/%d/stat" % pid) as f:
            ppid = int(f.read().rsplit(")", 1)[1].split()[1])
        with open("/proc/%d/comm" % ppid) as f:
            comm = f.read().strip()
    except (OSError, ValueError, IndexError):
        return None
    if ppid <= 1 or comm in SHELLS:
        return None
    return ppid


class DetectorV2(RansomGuard):
    def __init__(self, root, backups):
        super().__init__(root, backups)
        self.recent = {}      # process id -> {file: time of suspicious write}
        self.blocked = set()
        self.wiped = {}       # file -> entropy of the content before it was truncated

    def check(self):
        pid = fuse_get_context()[2]
        if pid in self.blocked:
            raise FuseOSError(errno.EPERM)
        if self.blocked and parent_of(pid) in self.blocked:
            raise FuseOSError(errno.EPERM)

    def old_data(self, path, offset, n):
        try:
            with open(self._p(path), "rb") as f:
                f.seek(offset)
                return f.read(n)
        except OSError:
            return b""

    def suspicious(self, path, data, offset):
        sample = data[:4096]
        if len(sample) < 256:
            return False
        new = entropy(sample)
        if new < MIN_NEW:
            return False
        old_sample = self.old_data(path, offset, len(sample))
        if len(old_sample) >= 256:
            old = entropy(old_sample)
        elif path in self.wiped:
            old = self.wiped[path]
        else:
            return False                 # new file: ignored
        return new - old >= MIN_JUMP

    def write(self, path, data, offset, fh):
        self.check()
        if self.suspicious(path, data, offset):
            pid = fuse_get_context()[2]
            keys = [pid]
            ppid = parent_of(pid)
            if ppid:
                keys.append(ppid)
            now = time.time()
            tripped = False
            for key in keys:
                files = {f: v for f, v in self.recent.get(key, {}).items()
                         if now - v[0] < WINDOW}
                files[path] = (now, pid)
                self.recent[key] = files
                spread = len({q for _, q in files.values()})
                if len(files) > MAX_FILES and (key == pid or spread >= 3):
                    self.blocked.add(key)
                    tripped = True
            if tripped:
                self.blocked.add(pid)
                print("ALERT: blocked process %d (parent %s)" % (pid, ppid), flush=True)
                raise FuseOSError(errno.EPERM)
        return super().write(path, data, offset, fh)

    def truncate(self, path, length, fh=None):
        self.check()
        if length == 0:
            try:
                with open(self._p(path), "rb") as f:
                    old = f.read(4096)
                if len(old) >= 256:
                    self.wiped[path] = entropy(old)
            except OSError:
                pass
        super().truncate(path, length, fh)

    def unlink(self, path):
        self.check()
        super().unlink(path)

    def rename(self, old, new):
        self.check()
        super().rename(old, new)

    def release(self, path, fh):
        self.wiped.pop(path, None)
        super().release(path, fh)


if __name__ == "__main__":
    store, mount, backups = sys.argv[1:4]
    FUSE(DetectorV2(store, backups), mount, foreground=True, nothreads=True)
