import os, tempfile

# only touches dummy files that it creates itself
mount = os.path.expanduser("~/rg-test/mount")
if not os.path.ismount(mount):
    raise SystemExit("Start detector.py first")
folder = tempfile.mkdtemp(prefix="victims-", dir=mount)
names = [os.path.join(folder, f"file{i}.txt") for i in range(10)]
for name in names:
    with open(name, "w") as f:
        f.write("important notes\n" * 256)

for name in names:
    try:
        with open(name, "r+b", buffering=0) as f:
            f.write(os.urandom(4096))
        print("scrambled", name)
    except PermissionError:
        print("BLOCKED at", name)
        break
