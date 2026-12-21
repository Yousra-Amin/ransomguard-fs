<h1 align="center">RansomGuard FS</h1>

<p align="center"><b>A file system that backs up, detects, blocks and undoes ransomware-style attacks</b></p>

<p align="center">
<img alt="Linux" src="https://img.shields.io/badge/Linux-WSL%202%20%7C%20Ubuntu-orange">
<img alt="Python" src="https://img.shields.io/badge/Python-3.12-blue">
<img alt="FUSE" src="https://img.shields.io/badge/FUSE-fusepy-informational">
<img alt="Course" src="https://img.shields.io/badge/NSU-CSE323%20Operating%20Systems-lightgrey">
</p>

<p align="center">
<a href="https://drive.google.com/file/d/1Ofcc-u0S4udP9ItGeT4jgBAbWi5TKB5u/view?usp=sharing"><img alt="Watch the demo video" src="https://img.shields.io/badge/Watch%20the%20demo%20video-Google%20Drive-red?style=for-the-badge&logo=googledrive&logoColor=white"></a>
</p>

<p align="center"><i>Yousra Amin (ID 2221044042), CSE323 Section 06, North South University</i></p>

## Results at a glance

| 4 of 6 | 0 files | 2 to 0 | 0.4 to 2.7 ms |
|:---:|:---:|:---:|:---:|
| attacks blocked after only 5 of 10 files (version 1: 1 of 5 tested) | left damaged after restore, in all 6 attack tests | false alarms out of 4 normal activities, version 1 to version 2 | extra time per file operation |

## Demo video

**[Watch the full demonstration on Google Drive](https://drive.google.com/file/d/1Ofcc-u0S4udP9ItGeT4jgBAbWi5TKB5u/view?usp=sharing)**

The recording shows normal use with automatic backups, a simulated ransomware attack being detected and blocked, the files being restored, and the test results.

## In 30 seconds

Ransomware overwrites many files quickly with random-looking data. A file system sees every file operation, so it can notice this and keep safe copies.

RansomGuard FS is a FUSE file system that:

1. **Backs up** a file before it is overwritten, truncated, renamed over or deleted.
2. **Detects** a process that replaces normal content with random-looking data in many files.
3. **Blocks** that process (its next writes fail with `EPERM`).
4. **Restores** the damaged files from the backups.

It changes no kernel code. It runs as a normal Python program and is a course prototype, not an antivirus. All attacks are simulated on dummy files.

## Pipeline

```mermaid
flowchart TD
    A[Application] -->|system call| K[Linux kernel: VFS and FUSE]
    K -->|request + caller PID| D{Detector: blocked or suspicious?}
    D -->|yes| X[Deny with EPERM and print ALERT]
    D -->|no| B[Backup layer: copy old file]
    B --> P[Passthrough: do the operation]
    B -->|copy| V[(backups folder)]
    P --> S[(storage folder)]
    R[restore.py] -->|reads| V
    R -->|writes| S
```

## Results

<<<<<<< Updated upstream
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
=======
All numbers come from `measure.py` on WSL 2 (Ubuntu), with 10 dummy files per attack. Attack and false-alarm tests are single runs.

### Files damaged by each attack
>>>>>>> Stashed changes

![Files damaged by each attack](chart_attacks.png)

| Attack | v1 blocked | v2 blocked | Files damaged (v2) | Damaged after restore |
|---|---|---|---|---|
| Fast random overwrite | yes | yes | 5 | 0 |
| Slow overwrite (one file every 2.5 s) | no | yes | 5 | 0 |
| Overwrite with base64 text | no | yes | 5 | 0 |
| 10 separate processes | no | yes | 5 | 0 |
| Delete 10 files | no | no | 10 | 0 |
| Write encrypted copies, delete originals | not tested | no | 10 | 0 |

Version 2 stops four attacks after 5 files. The two attacks that are not blocked are still fully recovered, because a backup is made before every change.

### False alarms on normal activity

![False alarms](chart_false_alarms.png)

Version 2 ignores writes to new files, which removed both false alarms (compressing files in one program, and copying random-looking files). A program that overwrote existing text files with compressed data could still be flagged.

### Cost of protection

![Overhead](chart_overhead.png)

Time for 300 files of 20 KB. Protection costs roughly 0.4 to 2.7 ms per file, because every request goes through user space and files are copied before they change.

## How the detector works

| | Version 1 (`detector.py`) | Version 2 (`detector_v2.py`) |
|---|---|---|
| Suspicious write | at least 256 bytes, entropy above 7.0 | replaces low-randomness data with data at least 2 bits per byte more random (and above 5.5) |
| New files | counted | ignored |
| Time window | 10 s | 30 s |
| Counted per | process | process and parent process (3 or more children) |
| Block when | more than 5 files | more than 5 files |

## Quick start

Requires Linux or WSL 2.

```bash
sudo apt install fuse3 python3-venv git
sudo apt install libfuse2t64    # libfuse2 on Ubuntu 22.04 or older
git clone https://github.com/Yousra-Amin/ransomguard-fs.git
cd ransomguard-fs
python3 -m venv venv && source venv/bin/activate
pip install fusepy matplotlib
mkdir -p ~/rg-test/storage ~/rg-test/mount ~/rg-test/backups
```

Terminal 1, start the file system:

```bash
<<<<<<< Updated upstream
cd ~/ransomguard-fs
source venv/bin/activate
=======
>>>>>>> Stashed changes
python detector_v2.py ~/rg-test/storage ~/rg-test/mount ~/rg-test/backups
```

Terminal 2, attack it and recover:

```bash
python3 simulator.py
victim=$(basename "$(ls -td ~/rg-test/mount/victims-* | head -1)")
python3 restore.py ~/rg-test/backups ~/rg-test/storage $victim
```

Run the full measurements with `python3 measure.py attacks`, `python3 measure.py benign` and `python3 measure.py overhead`. For repeated runs with mean and chart, use `python3 repeat_bench.py 5`.

<<<<<<< Updated upstream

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
=======
## Files

| File | Purpose |
|---|---|
| `passthrough.py` | Basic FUSE file system |
| `ransomguard.py` | Adds automatic backups |
| `detector.py` | Version 1 detector |
| `detector_v2.py` | Version 2 detector (recommended) |
| `simulator.py` | Harmless attack on dummy files |
| `restore.py` | Restores files from backups |
| `measure.py` | Attack, false-alarm and speed tests |
| `repeat_bench.py` | Repeated speed test with mean and chart |
>>>>>>> Stashed changes

## Limitations

- Delete-only and copy-and-delete attacks are not blocked, only recovered.
- Slow, low-randomness or already-compressed-file attacks can escape detection.
- The first 5 files are damaged before the block and need restoring.
- Restore can undo real changes from the last 10 minutes and does not remove files an attacker created.
- Anyone with direct access to the storage or backups folders can bypass it.
- Results come from simulated attacks, one run each, on one machine.
