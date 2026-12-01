# entropy-guard

Rob's personal Linux ransomware **detector prototype**.

Never run real ransomware samples against this. Isolated throwaway VM only if Rob asks.

## Goal

Measure how noisy **Shannon entropy of writes** looks on a real machine, *before* any blocking, freezer, or snapshot rollback.

Phase 1 is **log-only**. Detection policy, `-EPERM`, freeze, and undo are later work.

## Agreed design (later phases)

These are already agreed as the direction; they are **not** in this tree yet:

1. **Near-zero overhead via sampling.** Cheap entropy sketch on a small slice; escalate scoring only when a process looks suspicious.
2. **Combine entropy with behaviour**, not entropy alone: many existing-file rewrites, entropy jump old vs new, magic-number change, extension-changing rename, read-then-overwrite/delete, canary files.
3. **On detection:** deny writes (optional BPF LSM), then freeze/kill (SIGSTOP / cgroup freezer).
4. **Snapshot-backed undo** on Btrfs/ZFS (kernel-only delete of the suspicion snapshot; roll back that process's damage).
5. **Partial / intermittent encryption** still has to be visible (every Nth 4 KB block, header-only).

Phase 1 does **not** implement 2–5. It only emits per-write entropy so Rob can see the signal.

## Phase 1 scope (this PR)

Minimal **CO-RE eBPF** program + userspace reader:

| Does | Does not |
|------|----------|
| Attach `fentry/vfs_write` | BPF LSM deny / `-EPERM` |
| Sample a **fixed 256-byte** slice (first 256 of the write) | Copy the whole buffer |
| Byte histogram + Shannon entropy **in eBPF** | Userspace crypto, libcrypto uprobes |
| Ring buffer: pid, tgid, uid, comm, inode, dev, write size, sample size, entropy | Per-process window aggregation |
| Log to stdout and optional JSONL | journald, `/var/log`, freeze, snapshots, canaries |
| Regular files only | pipes, sockets, mmap, `writev`, io_uring `write_iter` |

Stack: **C + libbpf** (clang BPF backend + libbpf loader). Aya would also work; libbpf was the fastest path on a current Ubuntu kernel with BTF and clang already present.

## Attach point: why `vfs_write`, not BPF LSM (v1)

Sampling entropy needs the **write buffer**. `security_file_permission` (BPF LSM) is a permission check: it has the file and `MAY_WRITE`, not the bytes.

- **v1 (this PR):** `fentry/vfs_write` — covers `write()` / `pwrite()`. Log-only, never returns `-EPERM`.
- **Later deny path:** BPF LSM, once Rob wants blocking. This needs `CONFIG_BPF_LSM=y` **and** `bpf` in the active LSM list (`/sys/kernel/security/lsm`, usually `lsm=...,bpf` on the command line).

Open question for Rob: stay on `vfs_write`, add LSM later, or attach **both** (sample on VFS, deny on LSM).

Known coverage gaps (not blockers for a noise study): `vfs_writev` / `pwritev`, io_uring `write_iter`, `mmap` stores, NFS/SMB-specific paths.

## Kernel requirements

Required to **load and run** this prototype:

- Linux **6.4+** in practice (`bpf_for` numeric iterators; fentry + ringbuf date to 5.8, `bpf_strncmp` to 5.17)
- `CONFIG_DEBUG_INFO_BTF=y` and `/sys/kernel/btf/vmlinux`
- `CONFIG_BPF_SYSCALL=y`, BPF JIT recommended
- Privileges: **root**, or `CAP_BPF` + `CAP_PERFMON` + `CAP_SYS_ADMIN`

**BPF LSM is not required for phase 1.** It is only needed if we later attach `lsm/file_permission` (or similar) to deny. Check:

```bash
grep CONFIG_DEBUG_INFO_BTF /boot/config-$(uname -r)
ls /sys/kernel/btf/vmlinux
cat /sys/kernel/security/lsm          # 'bpf' present ⇒ LSM attach is possible later
```

Build machine: `clang` with BPF target, `make`, `python3` (embeds the `.bpf.o`), `libbpf` + `libelf` + `zlib`.

## Build

```bash
sudo apt install clang llvm make python3 libbpf-dev libelf-dev zlib1g-dev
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
| `tests/test_window` | Per-tgid window math on fake events: write counts, byte totals, mean/max millibits, tgid isolation | no |
| `tests/test_bpf_load` | `bpf_object__load` of the embedded CO-RE object, maps/program present. **No fentry attach.** | BTF + privilege; otherwise **SKIP** (exit 0) |
| `make smoke` / `scripts/smoke.sh` | Attach `fentry/vfs_write`, benign `dd` from `/dev/urandom` and `/dev/zero` | BTF **and** root (or `CAP_BPF`+`CAP_PERFMON`). SKIP if missing |

Full attach is kernel-only work: `CONFIG_DEBUG_INFO_BTF`, `/sys/kernel/btf/vmlinux`, and root. `make test` stays fast and does not require that.

`src/bpf/shannon.h` is the probe's sketch (shared with tests). `src/userspace/tgid_window.h` is the userspace window arithmetic; the daemon still emits per-write events until window aggregation is wired in.

Do **not** run ransomware samples.

## Run

```bash
sudo ./entropy-guard
# text lines on stdout, e.g.
# ktime_ns=... pid=... tgid=... uid=... comm=dd write_len=4096 sample_len=256 entropy=7.984 inode=... dev=8:1

sudo ./entropy-guard --jsonl /tmp/entropy.jsonl
sudo ./entropy-guard --quiet --jsonl -
sudo ./entropy-guard --max-events 20          # stop after 20 logged lines
```

`--jsonl PATH` appends one JSON object per event. `--jsonl -` writes JSONL to stdout (and skips text). `--max-events N` exits after N lines (useful for a quick look).

The daemon skips its own `tgid` **and** the `entropy-guard` comm in both eBPF and userspace, so logging JSONL to a regular file does not recurse. Still prefer a pipe or `--max-events` when you only want a sample: every other process's writes are noisy.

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

This is a **cheap sketch of the sample**, not a cryptographic test and not entropy of the whole write.

## Open questions for Rob

Please answer in the project chat (not only by merging the PR):

1. **Attach point for v1:** BPF LSM, `vfs_write` fentry, or both? (This PR picked `vfs_write` so we can see the bytes. LSM cannot sample the buffer.)
2. **Aggregation:** every sampled write (what you get now) vs per-process windows (e.g. 1s)?
3. **Privileges:** root-only daemon (now), or cap-limited + bpffs pin?
4. **Distro / kernel target:** which machines must this boot on? They need BTF; BPF LSM only if we attach LSM.
5. **Log destination:** stdout + optional JSONL (now), or also journald / a file under `/var/log`?
6. **License for the repo?** Sources are marked Dual BSD/GPL (libbpf convention) until you pick one.

## Layout

```
README.md
Makefile
src/bpf/entropy.bpf.c     # CO-RE fentry, sample + histogram + ringbuf
src/bpf/entropy.h         # shared event struct
src/bpf/shannon.h         # histogram + Q16.16 Shannon (probe + tests)
src/bpf/log2_q16.h        # Q16.16 log2 table
src/userspace/entropy-guard.c
src/userspace/tgid_window.h  # per-tgid count/mean/max (tests; daemon not wired yet)
tests/check.h
tests/test_shannon.c
tests/test_window.c
tests/test_bpf_load.c
scripts/embed.py
scripts/smoke.sh          # attach smoke; needs BTF + root
```
