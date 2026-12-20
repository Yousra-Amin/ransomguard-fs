# RansomGuard FS

A FUSE-based file system that detects ransomware-like mass rewriting, blocks the suspicious process and restores earlier file versions. Operating Systems course project.

> This is a course prototype, not an antivirus. Do not use it to protect real data.

## Problem

Ransomware overwrites many files with encrypted data in a short time. RansomGuard FS watches file operations, keeps copies of files before they change and stops a process that behaves this way.

## Architecture

```mermaid
flowchart TD
    A[Application] -->|system call| K[Linux kernel: VFS and FUSE]
    K -->|request| D{Detector: is the process blocked or suspicious?}
    D -->|yes| X[Deny with EPERM and print alert]
    D -->|no| B[RansomGuard: back up existing file]
    B --> P[Passthrough: perform the operation]
    B -->|copy| V[(backups folder)]
    P --> S[(storage folder)]
    R[restore.py] -->|reads| V
    R -->|writes| S
```

## How it works

- **Backup:** a file is copied before it is deleted, renamed, renamed over, truncated or first written through an open handle. Empty files are skipped.
- **Detection:** a write is suspicious if it is at least 256 bytes and its entropy (randomness) is above 7.0 bits per byte.
- **Blocking:** if one process makes suspicious writes to more than 5 files within 10 seconds, its further writes, truncations, deletions and renames are denied.
- **Restore:** for each file, the oldest backup from the last 10 minutes is copied back to storage.
- **Version 2 (detector_v2.py)** flags writes that turn low-randomness data into high-randomness data, ignores new files, uses a 30-second window and also groups by parent process. detector.py is the simpler first version.
| File | Purpose |
|---|---|
| `passthrough.py` | Basic FUSE file system |
| `ransomguard.py` | Adds automatic backups |
| `detector.py` | Adds detection and blocking (run this one) |
| `simulator.py` | Harmless attack on dummy files it creates |
| `restore.py` | Restores files from backups |

## Setup

Requires Linux or WSL 2.

```bash
sudo apt install fuse3 python3-venv git
sudo apt install libfuse2t64    # use libfuse2 on Ubuntu 22.04 or older
git clone https://github.com/Yousra-Amin/ransomguard-fs.git ~/ransomguard-fs
cd ~/ransomguard-fs
python3 -m venv venv
source venv/bin/activate
pip install fusepy
mkdir -p ~/rg-test/storage ~/rg-test/mount ~/rg-test/backups
```

## Usage

Terminal 1, start the file system:

```bash
cd ~/ransomguard-fs
source venv/bin/activate
python detector_v2.py ~/rg-test/storage ~/rg-test/mount ~/rg-test/backups
```

Terminal 2, simulate an attack and restore the files:

```bash
cd ~/ransomguard-fs
python3 simulator.py
victim=$(basename "$(ls -td ~/rg-test/mount/victims-* | head -1)")
python3 restore.py ~/rg-test/backups ~/rg-test/storage $victim
```

Press `Ctrl+C` in terminal 1 to stop.


## Results

Measured with `measure.py` on WSL 2 (Ubuntu), 10 dummy files per attack, one run each.

### Attacks

| Attack | v1 blocked | v2 blocked | Files damaged (v2) | Damaged after restore |
|---|---|---|---|---|
| Fast random overwrite | yes | yes | 5 | 0 |
| Slow overwrite (one file every 2.5 s) | no | yes | 5 | 0 |
| Overwrite with base64 text | no | yes | 5 | 0 |
| 10 separate processes | no | yes | 5 | 0 |
| Delete 10 files | no | no | 10 | 0 |
| Write encrypted copies, delete originals | not tested | no | 10 | 0 |

Version 2 blocks four of six attacks after 5 files. Restore recovered every file in every test, including the two attacks that were not blocked.

### False alarms

| Normal activity | v1 | v2 |
|---|---|---|
| Rewrite 20 text files | no | no |
| gzip 10 files, one process each | no | no |
| Compress 10 files in one program | false alarm | no |
| Copy 10 random-looking files | false alarm | no |

### Performance (300 files of 20 KB)

| Operation | No protection | v1 | v2 |
|---|---|---|---|
| Create | 0.02 s | 0.29 s | 0.80 s |
| Read | 0.00 s | 0.07 s | 0.11 s |
| Overwrite | 0.00 s | 0.43 s | 0.70 s |
| Delete | 0.00 s | 0.11 s | 0.21 s |

### Conclusion

Backup and restore were reliable in all tests. Detection stops fast and moderately evasive attacks, but delete-based and copy-and-delete attacks are not blocked, only recoverable.

## Limitations

- Slow attacks, attacks split across processes, low-entropy output and delete-only attacks can avoid detection.
- Compression or encryption tools may cause false alarms.
- The first 5 files are damaged before blocking and need restoring.
- Restore may undo legitimate changes made in the last 10 minutes, and does not remove files renamed by an attacker.
- Anyone who can access the storage or backup folders directly can bypass the protection.
- Backups are never cleaned up, and symbolic and hard links are not supported.
- A blocked process ID stays blocked until the file system restarts.

