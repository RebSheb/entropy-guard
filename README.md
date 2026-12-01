# entropy-guard

Rob's personal Linux ransomware **detector prototype**.

Never run real ransomware samples against this. Isolated throwaway VM only if Rob asks.

## License

Private repository. Copyright (c) 2026. **All rights reserved.** This is not open source; do not copy, publish, or relicense it.

The eBPF object still carries a GPL-compatible `license` section (`Dual BSD/GPL`) so the kernel verifier will attach GPL-only helpers. That is a kernel load rule, not a grant to redistribute the project. There is no OSI `LICENSE` file.

## Goal

Measure how noisy **Shannon entropy of writes** looks on a real machine, *before* any blocking, freezer, or snapshot rollback.

Phase 1 is **log-only**. Detection policy, freeze, and undo are later work. BPF LSM is attached observe-only; `-EPERM` is off unless a single kernel tgid is named.

## Agreed design (later phases)

These are already agreed as the direction; they are **not** in this tree yet:

1. **Near-zero overhead via sampling.** Cheap entropy sketch on a small slice; escalate scoring only when a process looks suspicious.
2. **Combine entropy with behaviour**, not entropy alone: many existing-file rewrites, entropy jump old vs new, magic-number change, extension-changing rename, read-then-overwrite/delete, canary files.
3. **On detection:** deny writes (optional BPF LSM), then freeze/kill (SIGSTOP / cgroup freezer).
4. **Snapshot-backed undo** on Btrfs/ZFS (kernel-only delete of the suspicion snapshot; roll back that process's damage).
5. **Partial / intermittent encryption** still has to be visible (every Nth 4 KB block, header-only).

Phase 1 does **not** implement 2–5. Hostile-window escalation to denser samples is also later; this tree emits **windows only**.

## Phase 1 scope

CO-RE eBPF program + userspace reader:

| Does | Does not |
|------|----------|
| Attach `fentry/vfs_write` (entropy) | Default `-EPERM` / blanket deny |
| Attach BPF LSM observe-only (`file_permission`, `inode_unlink`, `inode_rename`) | Freeze, snapshots, canaries |
| Sample a **fixed 256-byte** slice (first 256 of the write) | Copy the whole buffer; entropy on LSM hooks |
| Byte histogram + Shannon entropy **in eBPF** | Userspace crypto, libcrypto uprobes |
| Per-tgid window (default **1s**): bytes, write count, max/mean entropy, distinct inodes | One ring-buffer event per write |
| Ring buffer: one window summary per tgid interval | Per-write telemetry |
| journald + JSONL/text under `/var/log/entropy-guard/`; stdout in the foreground | pipes, sockets, mmap, `writev`, io_uring `write_iter` |
| Regular files only | Blocking unless `--lsm-deny --lsm-deny-tgid` |

Stack: **C + libbpf** (clang BPF backend + libbpf loader).

## Attach points: VFS for entropy, LSM for later deny

Sampling entropy needs the **write buffer**. LSM file hooks (`security_file_permission` / `lsm/file_permission`) are a permission check: they have the file and `MAY_WRITE`, not the bytes. There is no write buffer on LSM, so entropy **stays on VFS fentry**. LSM is the future deny / rename / unlink path, not an entropy source.

- **Entropy (always):** `fentry/vfs_write` — covers `write()` / `pwrite()`. Log-only, never returns `-EPERM`.
- **Deny path (attached, observe-only):** BPF LSM `lsm/file_permission` (kernel `security_file_permission`), `lsm/inode_unlink`, `lsm/inode_rename`. Logs deniable events. Does **not** return `-EPERM` unless `--lsm-deny --lsm-deny-tgid PID` (off by default; blanket deny is refused).

Known coverage gaps (not blockers for a noise study): `vfs_writev` / `pwritev`, io_uring `write_iter`, `mmap` stores, NFS/SMB-specific paths.

### BPF LSM: enable / disable

Default: LSM is **on**, observe-only.

```bash
sudo ./entropy-guard                 # vfs_write entropy + LSM observe
sudo ./entropy-guard --no-lsm        # disable LSM attach entirely
sudo ./entropy-guard --lsm-every     # log every file_permission MAY_WRITE (default: 1s per tgid)
# off-by-default deny, one kernel tgid only (the tgid= field in logs):
sudo ./entropy-guard --lsm-deny --lsm-deny-tgid 12345
```

`--lsm-deny` without `--lsm-deny-tgid` is rejected. Even with both, only that tgid is denied; everyone else stays observe-only. Use the **kernel tgid from entropy-guard logs**, which can differ from `getpid()` in a PID namespace.

LSM attach is best-effort. If the kernel lacks BPF LSM, the daemon prints a hint and keeps `vfs_write` entropy:

```bash
grep CONFIG_BPF_LSM /boot/config-$(uname -r)   # need y
cat /sys/kernel/security/lsm                    # must include bpf
# some kernels need bpf on the lsm= cmdline, then reboot
```

## Aggregation

Each qualifying `vfs_write` is still sampled (256 bytes). eBPF keeps a per-tgid map and dumps **one ring-buffer event per window** (default 1s):

- `bytes`, `writes`
- `entropy_max` / `entropy_mean` of the samples in that window
- `unique_inodes` (LRU-bounded; `unique_capped` is set if the inode map was full)

Windows also flush when the thread-group leader exits, so short-lived writers are not stuck waiting for the timer.

## Kernel requirements

Required to **load and run** this prototype:

- Linux **6.4+** in practice (`bpf_for` numeric iterators; fentry + ringbuf date to 5.8, `bpf_strncmp` to 5.17, `bpf_timer` to 5.15)
- `CONFIG_DEBUG_INFO_BTF=y` and `/sys/kernel/btf/vmlinux`
- `CONFIG_BPF_SYSCALL=y`, BPF JIT recommended
- Privileges: **root** (the right default for a later deny/freeze path). `CAP_BPF` + `CAP_PERFMON` + `CAP_SYS_ADMIN` can load a log-only probe on some kernels.

**BPF LSM** (observe-only attach; optional `--no-lsm`):

- `CONFIG_BPF_LSM=y`
- `bpf` in the active LSM list (`/sys/kernel/security/lsm`). Some kernels need `lsm=...,bpf` on the cmdline.

Check:

```bash
grep CONFIG_DEBUG_INFO_BTF /boot/config-$(uname -r)
grep CONFIG_BPF_LSM /boot/config-$(uname -r)
ls /sys/kernel/btf/vmlinux
cat /sys/kernel/security/lsm          # 'bpf' present ⇒ LSM attach works
```

Build machine: `clang` with BPF target, `make`, `python3` (embeds the `.bpf.o`), `libbpf` + `libelf` + `zlib` + `libsystemd`.

## Build

```bash
sudo apt install clang llvm make python3 libbpf-dev libelf-dev zlib1g-dev libsystemd-dev
make
```

Produces `./entropy-guard` (BPF object is compiled with clang `-target bpf` and embedded in the binary).

## Test

Userspace tests do **not** attach a probe. They are the default CI path.

```bash
make test
```

| Target | What it covers | Kernel / root |
|--------|----------------|---------------|
| `tests/test_shannon` | Shannon sketch vs zeros, repeating byte, unique 0..255 (8.000), 50/50 (1.000), LCG high-entropy fixture vs independent `log2` | no |
| `tests/test_window` | Per-tgid window math on fake per-write samples: write counts, byte totals, mean/max millibits, tgid isolation | no |
| `tests/test_bpf_load` | `bpf_object__load` of the embedded CO-RE object, maps/program present. **No fentry attach.** | BTF + privilege; otherwise **SKIP** (exit 0) |
| `make smoke` / `scripts/smoke.sh` | Attach `fentry/vfs_write`, benign `dd` from `/dev/urandom` and `/dev/zero` | BTF **and** root (or `CAP_BPF`+`CAP_PERFMON`). SKIP if missing |
| `scripts/smoke-lsm.sh` | Observe-only LSM events, then a scoped `--lsm-deny` tgid | BTF, root, and BPF LSM. Not required for `make test` |

Full attach is kernel-only work: `CONFIG_DEBUG_INFO_BTF`, `/sys/kernel/btf/vmlinux`, and root. `make test` stays fast and does not require that.

`src/bpf/shannon.h` is the probe's sketch (shared with tests). `src/userspace/tgid_window.h` is the userspace window arithmetic used by tests; the probe emits one ring-buffer record per tgid window.

Do **not** run ransomware samples.

## Run

Root, foreground:

```bash
sudo ./entropy-guard
```

That sends window records to:

- **journald** (`SYSLOG_IDENTIFIER=entropy-guard`; `journalctl -t entropy-guard`)
- **`/var/log/entropy-guard/events.jsonl`** and **`events.log`**
- **stdout** (text lines)

```bash
# ktime_ns=... window_ns=... pid=... tgid=... uid=... comm=dd bytes=8192 writes=2 unique_inodes=1 unique_capped=0 entropy_max=7.984 entropy_mean=7.200

sudo ./entropy-guard --jsonl /tmp/entropy.jsonl
sudo ./entropy-guard --quiet --jsonl -
sudo ./entropy-guard --window-ms 1000 --max-events 20
sudo ./entropy-guard --log-dir /tmp/eg-logs
sudo ./entropy-guard --no-lsm
```

`--jsonl PATH` appends one JSON object per window (`--jsonl -` writes JSONL to stdout and skips text). LSM lines in the same JSONL have `"kind":"lsm"`. `--max-events N` exits after N **windows** (LSM not counted). `--window-ms N` changes the per-tgid interval (default 1000). `--no-file` skips `/var/log` (or `--log-dir`). `--no-journal` skips sd-journal. `--no-lsm` skips BPF LSM attach.

The daemon skips its own `tgid` **and** the `entropy-guard` comm in both eBPF and userspace, so logging JSONL to a regular file does not recurse.

Ctrl-C detaches and exits. Nothing is pinned to bpffs.

### Benign smoke test (no malware)

In another shell, while the daemon is running:

```bash
dd if=/dev/urandom of=/tmp/eg-high bs=4096 count=2
dd if=/dev/zero    of=/tmp/eg-low  bs=4096 count=2
```

`/dev/urandom` on a 256-byte sample is **high** (typically ~7.0–8.0 bits/byte; small-n Shannon is biased below 8). `/dev/zero` is **0.0**. There is a `scripts/smoke.sh` wrapper (`make smoke`). It skips (exit 0) without BTF or root rather than hanging CI.

Do **not** run ransomware samples.

## Entropy sketch

On each `vfs_write` to a regular file:

1. Copy `min(count, 256)` bytes from the user buffer (`bpf_probe_read_user`).
2. Histogram the sample (256 buckets, per-CPU scratch map).
3. Shannon entropy \(H = \log_2 n - \sum c_i \log_2(c_i) / n\) in Q16.16, reported as millibits/byte (`7.984` → `7984`).
4. Fold that sample into the calling tgid's current window.

This is a **cheap sketch of the sample**, not a cryptographic test and not entropy of the whole write.

## Layout

```
README.md
Makefile
src/bpf/entropy.bpf.c     # CO-RE fentry + per-tgid windows
src/bpf/entropy.h         # shared window event struct
src/bpf/shannon.h         # histogram + Q16.16 Shannon (probe + tests)
src/bpf/lsm.bpf.c         # BPF LSM observe-only (future -EPERM)
src/bpf/lsm.h             # LSM event / config
src/bpf/log2_q16.h        # Q16.16 log2 table
src/userspace/entropy-guard.c
src/userspace/lsm-attach.c
src/userspace/lsm-attach.h
src/userspace/tgid_window.h  # per-tgid count/mean/max (tests)
tests/check.h
tests/test_shannon.c
tests/test_window.c
tests/test_bpf_load.c
scripts/embed.py
scripts/smoke.sh          # attach smoke; needs BTF + root
scripts/smoke-lsm.sh      # LSM observe + scoped deny; needs BPF LSM
```
