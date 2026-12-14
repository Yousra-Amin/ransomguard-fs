import os, shutil, sys, time

backups, storage, folder = sys.argv[1:4]
since = time.time_ns() - 10 * 60 * 10**9    # last 10 minutes
done = set()

for stamp in sorted(os.listdir(backups), key=int):   # oldest first
    if int(stamp) < since:
        continue
    base = os.path.join(backups, stamp)
    for root, _, files in os.walk(os.path.join(base, folder)):
        for name in files:
            src = os.path.join(root, name)
            rel = os.path.relpath(src, base)
            if rel not in done:
                dst = os.path.join(storage, rel)
                os.makedirs(os.path.dirname(dst), exist_ok=True)
                shutil.copy2(src, dst)
                done.add(rel)
                print("restored", rel)

print(len(done), "file(s) restored")
