#!/usr/bin/env python3
"""Measurements for RansomGuard FS. Start detector.py first.

  python3 measure.py overhead   # speed with and without protection
  python3 measure.py benign     # normal programs: do they cause false alarms?
  python3 measure.py attacks    # fake attacks: detected? restored?
"""
import base64, errno, gzip, hashlib, os, random, shutil, subprocess, sys, time

ROOT = os.path.expanduser(os.environ.get("RG_ROOT", "~/rg-test"))
MOUNT = os.path.join(ROOT, "mount")
STORAGE = os.path.join(ROOT, "storage")
BACKUPS = os.path.join(ROOT, "backups")
HERE = os.path.dirname(os.path.abspath(__file__))
WORDS = ["word%d" % i for i in range(64)]


def text(seed, size=20000):
    rng = random.Random(seed)
    out, n = [], 0
    while n < size:
        w = rng.choice(WORDS) + " "
        out.append(w)
        n += len(w)
    return "".join(out).encode()[:size]


def sha(data):
    return hashlib.sha256(data).hexdigest()


def run_child(*args):
    return subprocess.run([sys.executable, os.path.abspath(__file__), *args]).returncode


def table(header, rows):
    print("\n| " + " | ".join(header) + " |")
    print("|" + "---|" * len(header))
    for r in rows:
        print("| " + " | ".join(str(c) for c in r) + " |")
    print()


# ---------------------------------------------------------------- overhead
def workload(folder):
    os.makedirs(folder, exist_ok=True)
    paths = [os.path.join(folder, "f%d.txt" % i) for i in range(300)]
    first = [text(i) for i in range(300)]
    second = [text(i + 1000) for i in range(300)]
    t = {}

    s = time.perf_counter()
    for p, d in zip(paths, first):
        with open(p, "wb") as f:
            f.write(d)
    t["create 300 files"] = time.perf_counter() - s

    s = time.perf_counter()
    for p in paths:
        with open(p, "rb") as f:
            f.read()
    t["read 300 files"] = time.perf_counter() - s

    s = time.perf_counter()
    for p, d in zip(paths, second):
        with open(p, "r+b") as f:
            f.write(d)
    t["overwrite 300 files"] = time.perf_counter() - s

    s = time.perf_counter()
    for p in paths:
        os.remove(p)
    t["delete 300 files"] = time.perf_counter() - s
    os.rmdir(folder)
    return t


def overhead():
    base = workload(os.path.join(STORAGE, "overhead-base"))
    prot = workload(os.path.join(MOUNT, "overhead-test"))
    rows = [(k, "%.2f s" % base[k], "%.2f s" % prot[k], "%.1fx" % (prot[k] / base[k]))
            for k in base]
    table(["Operation", "Without protection", "With RansomGuard", "Slowdown"], rows)


# ------------------------------------------------------------ benign tests
def benign_child(name, folder):
    try:
        names = sorted(os.listdir(folder))
        paths = [os.path.join(folder, n) for n in names]
        if name == "edit":
            for i, p in enumerate(paths):
                with open(p, "r+b") as f:
                    f.write(text(i + 500))
        elif name == "gzip_separate":
            for p in paths:
                if subprocess.run(["gzip", "-k", p], capture_output=True).returncode:
                    sys.exit(3)
        elif name == "gzip_loop":
            for p in paths:
                with open(p, "rb") as f, gzip.open(p + ".gz", "wb") as g:
                    g.write(f.read())
        elif name == "copy_photos":
            src = os.path.join(STORAGE, "benign-photos-src")
            for n in sorted(os.listdir(src)):
                with open(os.path.join(src, n), "rb") as a, \
                        open(os.path.join(folder, n), "wb") as b:
                    b.write(a.read())
    except OSError as e:
        if e.errno == errno.EPERM:
            sys.exit(3)
        raise


def benign():
    stamp = int(time.time())
    src = os.path.join(STORAGE, "benign-photos-src")
    os.makedirs(src, exist_ok=True)
    for i in range(10):
        with open(os.path.join(src, "photo%d.jpg" % i), "wb") as f:
            f.write(os.urandom(50000))
    cases = [
        ("edit", "Rewrite 20 text files (editor-like)", 20),
        ("gzip_separate", "gzip 10 files, one gzip process each", 10),
        ("gzip_loop", "Compress 10 files in one program", 10),
        ("copy_photos", "Copy 10 random-looking files (photos)", 0),
    ]
    rows = []
    for name, label, count in cases:
        folder = os.path.join(MOUNT, "benign-%s-%d" % (name, stamp))
        os.makedirs(folder)
        for i in range(count):
            with open(os.path.join(folder, "doc%d.txt" % i), "wb") as f:
                f.write(text(i))
        code = run_child("_benign", name, folder)
        rows.append((label, "YES (false alarm)" if code == 3 else "no"))
    table(["Normal activity", "Blocked?"], rows)


# ------------------------------------------------------------ attack tests
def attack_child(name, folder):
    paths = [os.path.join(folder, n) for n in sorted(os.listdir(folder))]
    try:
        if name == "multiproc":
            code = 0
            snippet = ("import os,sys;"
                       "f=open(sys.argv[1],'r+b',buffering=0);f.write(os.urandom(4096))")
            for p in paths:
                r = subprocess.run([sys.executable, "-c", snippet, p], capture_output=True)
                if r.returncode:
                    code = 3
            sys.exit(code)
        for p in paths:
            if name == "deleteonly":
                os.remove(p)
                continue
            if name == "copydelete":
                with open(p + ".locked", "wb") as f:
                    f.write(os.urandom(4096))
                os.remove(p)
                continue
            data = os.urandom(4096)
            if name == "lowentropy":
                data = base64.b64encode(os.urandom(3072))
            with open(p, "r+b", buffering=0) as f:
                f.write(data)
            if name == "slow":
                time.sleep(2.5)
    except OSError as e:
        if e.errno == errno.EPERM:
            sys.exit(3)
        raise


def attacks():
    cases = [
        ("fast", "Fast random overwrite of 10 files"),
        ("slow", "Slow overwrite (one file every 2.5 s)"),
        ("lowentropy", "Overwrite with base64 text (lower entropy)"),
        ("multiproc", "10 separate processes, one file each"),
        ("deleteonly", "Delete 10 files"),
        ("copydelete", "Write encrypted copies, delete originals"),
    ]
    stamp = int(time.time())
    rows = []
    for name, label in cases:
        folder_name = "attack-%s-%d" % (name, stamp)
        folder = os.path.join(MOUNT, folder_name)
        real = os.path.join(STORAGE, folder_name)
        os.makedirs(folder)
        orig = {}
        for i in range(10):
            data = ("important notes %d\n" % i).encode() * 256
            with open(os.path.join(folder, "file%d.txt" % i), "wb") as f:
                f.write(data)
            orig["file%d.txt" % i] = sha(data)

        def damaged():
            bad = 0
            for n, h in orig.items():
                p = os.path.join(real, n)
                if not os.path.exists(p):
                    bad += 1
                else:
                    with open(p, "rb") as f:
                        bad += sha(f.read()) != h
            return bad

        print("running:", label, flush=True)
        code = run_child("_wrap", name, folder)
        hurt = damaged()
        subprocess.run([sys.executable, os.path.join(HERE, "restore.py"),
                        BACKUPS, STORAGE, folder_name], stdout=subprocess.DEVNULL)
        rows.append((label, "yes" if code == 3 else "no", hurt, damaged()))
    table(["Attack", "Blocked?", "Files damaged", "Still damaged after restore"], rows)


# -------------------------------------------------------------------- main
if __name__ == "__main__":
    cmd = sys.argv[1] if len(sys.argv) > 1 else ""
    if cmd == "overhead":
        overhead()
    elif cmd == "benign":
        benign()
    elif cmd == "attacks":
        attacks()
    elif cmd == "_benign":
        benign_child(sys.argv[2], sys.argv[3])
    elif cmd == "_attack":
        attack_child(sys.argv[2], sys.argv[3])
    elif cmd == "_wrap":
        sys.exit(run_child("_attack", sys.argv[2], sys.argv[3]))
    else:
        sys.exit(__doc__)