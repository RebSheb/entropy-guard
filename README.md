# entropy-guard

Rob's personal Linux host filesystem **monitor / detector**. Shannon entropy of writes is one signal, alongside rewrite, rename, unlink, magic flips, and canaries.

Never run real ransomware samples against this. Isolated throwaway VM only if Rob asks.

## License

Private repository. Copyright (c) 2026. **All rights reserved.** This is not open source; do not copy, publish, or relicense it.

The eBPF object still carries a GPL-compatible `license` section (`Dual BSD/GPL`) so the kernel verifier will attach GPL-only helpers. That is a kernel load rule, not a grant to redistribute the project. There is no OSI `LICENSE` file.

## Goal

Watch which process touched which file, score ransomware-like bursts (entropy is one input), and keep an observe-only record that a later undo path can use.

**Default is still observe/log-only.** Behaviour scoring and canary trips always log. `SIGSTOP`, cgroup freeze, and scoped LSM `-EPERM` stay off until Rob passes explicit flags. Snapshot undo is still queued.

## Agreed design

1. **Near-zero overhead via sampling.** Cheap entropy sketch on a small slice; escalate Shannon density only when a process looks hot. Scoring is **userspace**, not in the eBPF write path.
2. **Combine entropy with behaviour** (this tree): high-entropy windows + write/inode rate, LSM MAY_WRITE rewrites, extension-changing renames, unlinks especially after high entropy, decoy canary files, and a file-type flip taken from the same 256-byte Shannon sample (no extra read).
3. **On detection (opt-in):** freeze with `SIGSTOP` and optional cgroup v2 freezer; optionally enable the existing **scoped** LSM deny for that tgid. No blanket deny.
4. **Snapshot-backed undo** on Btrfs/ZFS — later. The file ledger is the observe-only resume point; freeze/deny stay off by default.
5. **Partial / intermittent encryption** still has to be visible (every Nth 4 KB block, header-only) — sampling policy, later.

This tree samples Shannon (not every write), can escalate one tgid to every-write Shannon after a hot sample, emits **windows**, and folds those windows plus LSM events into a rolling per-tgid **score**. Scores also roll up per **container cgroup** and per **parent/session** so a fork-per-file writer still crosses warn.

## Phase 1 + behaviour layer

CO-RE eBPF program + userspace reader:

| Does | Does not |
|------|----------|
| Attach `fentry/vfs_write` (entropy) | Default `-EPERM` / blanket deny |
| Attach BPF LSM observe-only (`file_permission`, `inode_unlink`, `inode_rename`, `file_open`, `mmap_file`) | Snapshots / undo |
| Sample a **fixed 256-byte** slice when the policy says to | Copy the whole buffer; entropy on LSM hooks; Shannon on every write by default |
| Byte histogram + Shannon **in eBPF** on a subset of writes (tunable) | Userspace crypto, libcrypto uprobes |
| Per-tgid window (default **1s**): bytes, writes, Shannon samples, max/mean, inodes | One ring-buffer event per write; scoring in eBPF |
| Userspace rolling score + canary trip + optional freeze | Opening files from userspace on every write |
| Header type from the existing 256-byte sample; per-inode last type | Shannon on every write; a second buffer copy for magic |
| Path and process allowlists (opt-in; default still sees every regular file) | Freezing an allowlisted process |
| Host policy file and area presets (documents, `/etc`, service data, scratch); scoped deny/freeze from that policy when flags are set | Kubernetes CRDs, pod selectors, or default-on deny/freeze |
| Localhost dashboard, `/metrics`, and `entropy-guard status` (JSONL/journald stay the log) | Anything that writes the disk on the hot path |
| Process identity cache (exec/fork/exit): binary, parent, start time | A per-exec log firehose; full ancestor chain to pid 1 |
| File ledger `{tgid, inode, dev, path, op}` on rewrite, rename, unlink, canary, open, read-then-overwrite, mmap | Snapshot undo, pre-images, or write blocking |
| Ring buffer: one window summary per tgid interval | Per-write telemetry |
| journald + JSONL/text under `/var/log/entropy-guard/`; stdout in the foreground | Shannon on mmap stores, io_uring `write_iter`, or splice |
| Regular files only | Blocking unless `--lsm-deny` names a tgid or a scoped policy deny rule |

Stack: **C + libbpf** (clang BPF backend + libbpf loader).

## Attach points: VFS for entropy, LSM for later deny

Sampling entropy needs the **write buffer**. LSM file hooks (`security_file_permission` / `lsm/file_permission`) are a permission check: they have the file and `MAY_WRITE`, not the bytes. There is no write buffer on LSM, so entropy **stays on VFS fentry**. LSM is the future deny / rename / unlink path, not an entropy source.

- **Entropy (always):** `fentry/vfs_write` — covers `write()` / `pwrite()`. `fentry/vfs_iter_write` covers `writev` / `pwritev` / `pwritev2` (the first iovec is sampled; the whole iter length counts). A per-CPU owner flag skips `vfs_iter_write` while the same task is inside `vfs_write`, so a kernel that nests them is not counted twice. Log-only, never returns `-EPERM`.
- **Path scope:** `fentry/security_file_permission` walks dentry ancestors by host dev+inode (`bpf_loop`, depth 24). It does not use `bpf_d_path`.
- **Deny path (attached, observe-only):** BPF LSM `lsm/file_permission` (kernel `security_file_permission`), `lsm/inode_unlink`, `lsm/inode_rename`. Logs deniable events. Does **not** return `-EPERM` unless `--lsm-deny` is set. `--lsm-deny --lsm-deny-tgid PID` denies that one tgid. `--lsm-deny` with a loaded policy `deny` rule denies the matching write, unlink, or rename in the kernel. Path deny uses host dev+inode. Blanket deny is refused.
- **Open and overwrite (observe-only):** BPF LSM `lsm/file_open` records a regular-file open (1s per-tgid cooldown unless `--lsm-every`) and remembers a read of that inode by that tgid and `start_boottime`. A later `MAY_WRITE` or writable shared `mmap` of the same inode within 60s emits `read_overwrite`. Open itself does not score. A reused tgid does not inherit the previous process's read.
- **mmap (observe-only):** BPF LSM `lsm/mmap_file` logs `PROT_WRITE|MAP_SHARED` maps of regular files. Page-fault hooks are not used. Shannon still needs a write buffer, so mmap stores are identity only.

io_uring writes and splice-to-file still take `security_file_permission`, so rewrite, ledger, and canary attribution already see them. Extra `io_write` / `do_splice` programs would add kernel-version-sensitive cost without a new monitor identity. Shannon of those writes stays a VFS-fentry gap. NFS/SMB-specific paths remain uncovered.

### BPF LSM: enable / disable

Default: LSM is **on**, observe-only.

```bash
sudo ./entropy-guard                 # vfs_write entropy + LSM observe
sudo ./entropy-guard --no-lsm        # disable LSM attach entirely
sudo ./entropy-guard --lsm-every     # log every file_permission / open / mmap (default: 1s per tgid)
# off-by-default deny, one kernel tgid only (the tgid= field in logs):
sudo ./entropy-guard --lsm-deny --lsm-deny-tgid 12345
# or scoped policy deny (still off unless --lsm-deny):
sudo ./entropy-guard --policy examples/policy.yaml --lsm-deny
```

`--lsm-deny` without `--lsm-deny-tgid` is rejected unless the loaded policy names a scoped `deny` rule. `--lsm-deny-tgid` still denies only that tgid. A policy `deny` matches one tgid, binary, cgroup, or path area; the first matching rule wins. Path is the human selector; the LSM hook matches host inode identity so a hard link cannot skip a bound directory by using another name. Use the **kernel tgid from entropy-guard logs**, which can differ from `getpid()` in a PID namespace. `--lsm-deny-tgid` stays until you clear it. `--freeze-deny` with `--freeze` inserts the offending tgid with a 60 second expiry, and also arms policy deny. `--freeze-deny` without `--freeze` stays dry-run. An empty map and an unarmed policy deny nobody.

LSM attach is best-effort. If the kernel lacks BPF LSM, the daemon prints a hint and keeps `vfs_write` entropy:

```bash
grep CONFIG_BPF_LSM /boot/config-$(uname -r)   # need y
cat /sys/kernel/security/lsm                    # must include bpf
# some kernels need bpf on the lsm= cmdline, then reboot
```

## Aggregation and sampling

Every regular-file `vfs_write` updates that tgid’s `bytes` / `writes`. Shannon of the first 256 bytes runs only when the **sampling policy** says so (default **balanced**, for a workstation that wants speed with a small detection miss rate):

| Profile | `--profile` | Shannon when |
|---------|-------------|--------------|
| **balanced** (default) | `balanced` | first **2** writes in the window; first write to a **new inode** (cap **32**); every **16th** other write; then **every** write on that tgid after a sample ≥ **6.0** bits/byte (this window + next). Emits a window **immediately** on first escalate. |
| **detect** | `detect` or `--sample-all` | every `vfs_write` (old behaviour; strongest catch, ~4–5× slower on busy 4 KiB writes) |
| **perf** | `perf` | first 1 write, 8 new inodes, every **32nd**, escalate at 6.5 |

Knobs (override the profile; pick them for the role of the machine):

```bash
sudo ./entropy-guard                           # balanced
sudo ./entropy-guard --profile detect          # fileserver / “catch it on write 1, pay the CPU”
sudo ./entropy-guard --profile perf            # thinner
sudo ./entropy-guard --sample-every 8 --escalate-bits 5.5
sudo ./entropy-guard --sample-first-k 0 --sample-inode-cap 0 --sample-every 0  # count only
```

`entropy_max` / `entropy_mean` are over **Shannon-scored samples only** (`samples` in the log). `writes` is still every write. `unique_inodes` is LRU-bounded (`unique_capped` if the map was full).

Windows also flush when the thread-group leader exits, so short-lived writers are not stuck waiting for the timer.

## Process identity cache

A small exec/fork/exit cache records binary path, parent tgid, and start time. Allowlists (`--allow-exe`), canary attribution, parent rollup, and log lines use that cache first. Resolve re-reads the BPF map so a later exec or tgid reuse replaces the cached binary. `/proc` is a seed at daemon start and a fallback while the process is still alive, and only when the kernel tgid matches `getpid()`. Leader exit keeps a tombstone so a late LSM or canary event can still name the writer. Exec events are **not** logged one-by-one. The LSM object reuses the entropy `proc_ident` map so exec/fork/exit stay visible after an LSM touch. A tombstone is replaced on the next write or LSM event from a reused tgid.

## File ledger

On rewrite (LSM `file_permission` MAY_WRITE), rename, unlink, canary, open, read-then-overwrite, and writable shared mmap, userspace records `{tgid, inode, dev, path, op}` to `/var/log/entropy-guard/ledger.jsonl` (or `--log-dir`). Path is the basename from the LSM dentry, or the canary’s full path. The ledger is durable enough for a later undo; this tree does **not** snapshot or restore files. Open, rewrite, overwrite, and mmap records follow the same 1s per-tgid LSM cooldown unless `--lsm-every`.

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

The dev+inode walk is one `bpf_loop` body, not 24 copies of the rule checks. That is what used to push `eg_file_permission` past the verifier's one-million-instruction cap on newer clang. The object loads with clang 18 and clang 20 on a 6.12 kernel (`tests/test_bpf_load`). Clang 21 and a 7.0 kernel were not available in the environment that produced this tree.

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
| `tests/test_sample` | Balanced/detect/perf policy: which writes get Shannon | no |
| `tests/test_score` | Rolling score math: entropy/rate weights, rate-only dampening, magic-flip weight (capped), LSM rewrite/rename/unlink/open/overwrite/mmap, decay, warn vs action, canary, container/parent aggregates | no |
| `tests/test_canary` | Distinctive name check, inode+dev match, temp-dir create does not self-trip, write trip after arm | no |
| `tests/test_freeze` | Self-skip and dry-run (does not SIGSTOP other processes) | no |
| `tests/test_magic` | Header classify (PDF, JPEG, PNG, ZIP, ELF, …) and flip rules: type change, high-entropy unknown, zero-fill does not erase | no |
| `tests/test_scope` | Watch/ignore prefixes, canary-under-ignore, `/tmp` vs `/tmp2`, deep paths, dev+inode walk (including a 9th ancestor and fail-open), overlay upperdir, process ignore vs nofreeze, workstation/server presets, motd exe prefix, config lines | no |
| `tests/test_cgroup` | Container cgroup parse (leaf and nested libpod/docker/containerd/crio, k8s pod nesting), freeze refusal, image/name allow rules, uid_map | no |
| `tests/test_pwritev2` | `pwritev2` of two iovecs; the sampler keeps the first 256 bytes of the first segment | no |
| `tests/test_telemetry` | Per-tgid window series, warn/action/magic counts, Prometheus text, same-ktime merge, process-cache and ledger gauges, status identity, JSON path escape | no |
| `tests/test_proc` | Process cache put/get, exit tombstone, `/proc` seed of self, slot cap | no |
| `tests/test_ledger` | Ledger ops, top-tgid rank, LSM unlink/open/overwrite/mmap mapping, JSONL durability | no |
| `tests/test_policy` | Host policy parse, first-match, AND selectors, inode prefix, inert deny/freeze, tgid selector, inode-only deny, Kubernetes keys refused, path normalize, whole-component cgroup match, cgroup component prefix (`libpod-`), safe file load, mixed-inode ignore vs deny, overlong fd path, area presets compiled to the same rules as `examples/areas.yaml` | no |
| `tests/test_dashboard` | Dashboard HTML reads `/dashboard.json`, JSONL, and the ledger; bounded file tails; FIFO and symlink refused | no |
| `tests/test_metrics` | Loopback `/`, `/dashboard.json`, `/metrics`, `/status`, `/events`, `/ledger`; Host must be loopback; Prometheus text unchanged | no |
| `tests/test_bpf_load` | `bpf_object__load` of the embedded CO-RE object (verifier), including `eg_file_permission`, `eg_file_open`, `eg_mmap_file`, `entropy_vfs_iter_write`, and the exec/fork/exit cache programs. **No fentry attach.** | BTF + privilege; otherwise **SKIP** (exit 0) |
| `make smoke` / `scripts/smoke.sh` | Attach `fentry/vfs_write`, benign `dd` from `/dev/urandom` and `/dev/zero` | BTF **and** root (or `CAP_BPF`+`CAP_PERFMON`). SKIP if missing |
| `make smoke-podman` / `scripts/smoke-podman.sh` | Dry-run only. Rootless and, with passwordless sudo, rootful podman: postgres and nginx, own layer, named volume, bind mount, dummy `urandom` overwrite and rename to `.locked`. Requires a `container_id` on the log when podman runs. Skips with exit 0 when `podman` is missing | podman; does not pass `--freeze` |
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
sudo ./entropy-guard --profile detect
```

`--jsonl PATH` appends one JSON object per record (`--jsonl -` writes JSONL to stdout and skips text). Window lines have `"kind":"window"`; magic flips `"kind":"magic"`; LSM lines `"kind":"lsm"`; score crossings `"kind":"score"`; canary trips `"kind":"canary"`; freeze decisions `"kind":"freeze"`; a matched policy `log` / `ignore` / `nofreeze` / live `deny` or `freeze` is `"kind":"policy"`. `--max-events N` exits after N **windows** (other kinds not counted). `--window-ms N` changes the per-tgid interval (default 1000). `--no-file` skips `/var/log` (or `--log-dir`). `--no-journal` skips sd-journal. `--no-lsm` skips BPF LSM attach. `--profile` / `--sample-*` / `--escalate-bits` set Shannon density (see Aggregation).

JSONL and journald are the record of what happened. The daemon also listens on **127.0.0.1:9108** (loopback only) for a scrape, a short status dump, and a built-in dashboard, on a thread that does not share the ring-buffer poll. `--metrics 127.0.0.1:PORT` moves it; `--no-metrics` turns it off. A bind failure is a warning; entropy logging continues. A client that does not read is closed after a short deadline.

Open `http://127.0.0.1:9108/` in a browser on the same machine. The page reads `/dashboard.json`, a tail of `events.jsonl`, and a tail of `ledger.jsonl`. `/status` stays the text dump for `entropy-guard status`. Hot processes show binary, parent, parent binary, uid, and cgroup; container name and image appear as labels when the writer is in a container. The same lines name the allowlist or policy rule that matched, the last ledger ops for that tgid (op, basename, inode), and open / read-then-overwrite interest on each tgid window. `/metrics` stays Prometheus text. Paths and inodes are not metric labels. The dashboard does not freeze, deny, or write the disk. Requests whose `Host` is not loopback are refused.

```bash
curl -s http://127.0.0.1:9108/            # built-in dashboard
curl -s http://127.0.0.1:9108/dashboard.json
curl -s http://127.0.0.1:9108/metrics    # Prometheus text
curl -s http://127.0.0.1:9108/status     # hot tgids, binary, parent, rule, ledger, windows
curl -s http://127.0.0.1:9108/events     # recent JSONL
curl -s http://127.0.0.1:9108/ledger     # recent ledger.jsonl
entropy-guard status                     # same dump, no root
entropy-guard status --metrics 127.0.0.1:9109
```

## Behaviour score (userspace)

Each entropy window and each LSM event updates a per-tgid rolling integer. Decay is `score = score * 3 / 4` about once per second of that tgid’s activity. Nothing heavier than the existing 256-byte Shannon sample runs in eBPF.

| Signal | When | Default points |
|--------|------|----------------|
| `entropy_max` + `entropy_mean` | `samples>0` and max ≥ **7.0**, mean ≥ **5.5** bits/byte | `--weight-entropy` **30** |
| `entropy_max` only | max hot, mean not | 12 (not separately flagged) |
| `write_rate` | `writes` ≥ `--writes-hot` **8** | **15** with entropy in the same window; **¼** of that when the window is rate-only |
| `inode_rate` | `unique_inodes` ≥ `--inodes-hot` **4** | **15** with entropy; **¼** when rate-only |
| `rewrite` | LSM `file_permission` MAY_WRITE/APPEND (existing-file rewrite proxy) | `--weight-rewrite` **6** |
| `read_overwrite` | same tgid read that inode, then wrote or mapped it writable within 60s | `--weight-read-overwrite` **12** |
| `mmap` | LSM `mmap_file` with `PROT_WRITE` and `MAP_SHARED` | `--weight-mmap` **6** |
| `rename` | LSM rename, same extension | **4** |
| `rename_ext` | LSM rename, last `.suffix` changed (names copied on the rename hook only) | **18** |
| `unlink` | LSM unlink | **8** |
| `unlink_after_entropy` | unlink while that tgid still has a high-entropy TTL (3 windows) | **22** |
| `magic` | recognised header flipped this window (see below); at most **3** flips count | `--weight-magic` **25** each |
| `canary` | LSM or path touch of a decoy | **1000** (always action) |

Thresholds: `--score-warn` **40** (log `level=warn`), `--score-action` **80** (log `level=action`, then freeze path). **Action requires an entropy signal or a canary.** Rename, unlink, rewrite, read-then-overwrite, and mmap add nothing until a window has carried entropy, and a score that is only metadata or write-rate stays at warn. A plain `file_open` does not score. Process name, container name, and image are not exemptions: a writer whose `comm` is `postgres` still scores rename and unlink once entropy has been seen. To quiet a real database, use `--allow-exe` of that binary or `--allow-container id=<full id>:nofreeze`. JSONL `signals=` lists which bits contributed to the crossing. One magic flip (25) stays under warn; three (75) stay under action unless entropy or rate also add points. Tune weights if warn is too chatty on backups or compiles.

Per-tgid scores also fold into a **container** aggregate (cgroup id) and a **parent** or **session** aggregate (parent tgid, else pgrp). A fork-per-file job that keeps each tgid under warn still crosses warn/action on the group. Those events set `agg=` and `members=` (member tgids). The freeze target is the container cgroup when `--cgroup-freeze` can name it, otherwise the parent; dry-run by default.

## Magic flips

Classification runs only when a write is **already** Shannon-sampled, the file offset is **0**, and at least **8** bytes were copied. The first 8–16 of those bytes are matched (PDF, JPEG, PNG, GIF, ZIP/Office Open XML, ELF, gzip, OLE, RAR, 7z, xz, bzip2, SQLite, PE, RIFF, MP4, Ogg). There is no second `bpf_probe_read_user` and no userspace `open()` on the write path.

A small LRU (inode, device) remembers the last **recognised** type. A flip is:

- recognised type → a different recognised type (PNG saved as JPEG, PDF overwritten by a ZIP), or
- recognised type → unknown **and** that sample’s Shannon is ≥ `--magic-high-bits` (default **7.0**).

A low-entropy unknown (zeros, a short text rewrite) does **not** flip and does **not** clear the remembered type. The first time an inode is seen is not a flip. Sub-8-byte writes and writes that do not start at offset 0 are invisible to this check. Encryption that leaves the original header in place does not flip. Because magic rides the sampler, a header rewrite is seen on the balanced profile when it is one of the first writes, a new inode, every 16th write, or an escalated tgid.

False positives to expect: a real re-encode or “save as”, and a truncate-and-rewrite that plants a new header. Those are genuine type changes; one of them should not reach action by itself. A zero-fill of a PDF does not look like ransomware here (entropy is low, cache kept) — the entropy and unlink signals cover bulk destruction better than magic does.

## Allowlists and path scope

Default is unchanged: every regular file is scored, and nothing is frozen until `--freeze`. Scope is opt-in so a noise study still sees the machine.

```bash
sudo ./entropy-guard --scope workstation
sudo ./entropy-guard --scope server
sudo ./entropy-guard --config examples/workstation.conf
sudo ./entropy-guard --watch /home --watch /etc --ignore /tmp --ignore /var/log \
    --allow-comm firefox=nofreeze --allow-comm updatedb=ignore \
    --allow-exe /usr/bin/rsync=ignore --allow-cgroup 42=nofreeze
```

| Knob | Effect |
|------|--------|
| `--watch PATH` | With any watch rule, only those trees are scored. Paths outside them are dropped. |
| `--ignore PATH` | Drop writes under PATH. `/tmp` does not match `/tmp2` (component prefix, not a string prefix). |
| `--canary-dir PATH` | Forced on even when a parent is ignored. A canary trip still logs. |
| `--allow-comm NAME=ignore` | Drop that `comm` before the window and before Shannon. A canary hit still scores and can freeze: comm-only ignore is overridden. Exe and cgroup ignore are not. `comm` is 15 bytes and spoofable — prefer `--allow-exe` or `--allow-cgroup` for anything you trust. |
| `--allow-comm NAME=nofreeze` | Score and alarm, never `SIGSTOP` / cgroup-freeze / scoped deny. Freeze log says `mode=allowlist`. |
| `--allow-container SPEC` | `id=FULL:ignore` or `:nofreeze` (exact id, not a prefix). `name=` and `image=` accept `:nofreeze` only; they are spoofable and are refused for ignore. A canary under an ignored container still trips. |
| `--allow-exe PATH=MODE` | Full executable path (not a prefix). |
| `--allow-cgroup ID\|PATH=MODE` | cgroup v2 id, or a cgroup directory (its inode, which is what the kernel reports). |
| `--scope workstation` | Same rules as `examples/workstation.conf`. |
| `--scope server` | Same rules as `examples/server.conf`. Persistent trees without `/home`; same extract/motd allowlists. |

`ignore` wins over `nofreeze` if both could match, except a canary trip: comm-only ignore does not hide it, and a matching `nofreeze` rule still blocks the freeze. Each process rule sets one of comm, exe, or cgroup. String path rules are absolute, at most 8 components, 31 bytes each, 24 path rules and 16 process rules. A longer path (a rootless volume is often 9 components, and a 64-hex directory name does not fit in 31 bytes) is kept as a deep path and matched only by dev+inode.

Path filtering uses the host kernel dev+inode of each watch, ignore, and canary directory, the overlay `upperdir` when mountinfo shows an overlay covering that path, and the inode of every mountpoint that sits under a rule. Mountinfo is read line by line and octal escapes (`\040`, `\011`, `\054`, `\134`) are decoded. The probe walks `d_parent` up to 24 times with `bpf_loop` and looks each ancestor up in a hash map. `bpf_d_path` is writer-mount-namespace relative, so it is not used. A walk that stops on the host `/` inode with watches and no match is dropped. A walk that stops at a bind, volume, or overlay mount root (that inode is not `/`) with no match fails open, so an in-scope container write is not dropped. The verdict cache key includes the parent inode, so a rename from an ignore directory into a watch directory is walked again. A cache miss is kept. The executable allowlist still walks the mount-relative dentry chain, so `--allow-exe` can miss a binary that lives on another mount.

Workstation preset (not loaded unless you ask): watch `/home`, `/root`, `/etc`, `/opt`, `/srv`, `/var/lib`; ignore `/tmp`, `/var/tmp`, `/run`, `/dev/shm`, `/var/cache`, `/var/log`, `/etc/update-motd.d`; nofreeze `firefox`, `firefox-esr`, `chrome`, `chromium`, `systemd-journal`; ignore `updatedb`, `apt`, `dpkg`, `00-header`, `storage-driver`, `containers-stor`; ignore exe `/usr/bin/podman`, `/usr/bin/fuse-overlayfs`, and anything under `/etc/update-motd.d/`. Server preset is the same extract/motd allowlists without the browser nofreeze list, and it does not watch `/home`. `allow-exe PATH/` (trailing slash) is a directory prefix. Config file lines are `watch|ignore|canary PATH` and `allow-comm|allow-exe|allow-cgroup SPEC ignore|nofreeze`. Apply order: preset, then `--config`, then the CLI flags, then canary directories.

## Host policy

`--policy FILE` loads named rules. No policy file keeps today's behaviour: every regular file is scored, nobody is frozen. The file copies Tetragon's TracingPolicy *shape* only: **hook**, **selector**, **action**. There is no Kubernetes CRD, namespace, pod, or workload selector. Container processes on this host match by cgroup id or path, or by exact container id.

```bash
sudo ./entropy-guard --policy examples/policy.yaml
./entropy-guard policy examples/policy.yaml    # list rules, no probe
```

| Piece | Meaning |
|------|---------|
| Hook | `write`, `lsm.file_permission`, `lsm.inode_rename`, `lsm.inode_unlink`, `canary`, `lsm.file_open`, `lsm.read_overwrite`, `lsm.mmap_file`, or `any` |
| Selector | `path` (directory prefix, bound to host dev+inode at load), `binary`, `cgroup` (id or path), `uid`, `tgid`, `container` (exact id). Fields in one selector AND together. A relative cgroup selector matches a whole component. One that ends in `-` matches the start of that component (`libpod-` matches `libpod-<id>.scope`, not `notlibpod-`). |
| Action | `log`, `ignore`, `score`, `nofreeze`. `log` still scores and records that the named rule fired; `score` is the quiet default observe path. `deny` and `freeze` may be named. `freeze` stays inert unless `--freeze`; when live it uses the existing dry-run / `SIGSTOP` / optional `cgroup.freeze` path, after deny. `deny` stays inert unless `--lsm-deny`, or `--freeze-deny` together with `--freeze`. Live deny is LSM `-EPERM` on write, unlink, and rename, scoped to the matching selector. `--freeze-deny` without `--freeze` logs dry-run and does not deny. A selector-less `ignore` or `deny`/`freeze`, or a `deny`/`freeze`/`ignore` whose only selector is `path: /`, is refused. `path: /` plus another selector such as `tgid` is scoped and accepted. |

The first matching rule wins. Path-only observe rules can still be bypassed with hard links. Deny prefers host inode identity: the path is bound at load, and a match needs that inode or one of its bound ancestors. An unbound path deny fails open. Paths collapse `//`, strip a trailing slash, and reject `.` or `..`. A write window matches a path selector from the last vfs_write inode. `ignore` and `nofreeze` path rules do not apply when that window touched more than one inode, or when `unique_capped` is set. `deny`, `freeze`, `log`, and `score` path rules still apply to that last path. Cgroup selectors match a whole path component or prefix, not a substring. A relative selector that ends in `-` matches the start of one component, which is how a systemd container scope (`libpod-<id>.scope`, `docker-<id>.scope`) is named without a pod or namespace. Host processes use their cgroup path even when they are not in a container. The policy file must be a regular file (no symlink), at most 1 MiB, with no NUL bytes, and at least one rule. At most 64 rules are loaded, counting area presets. A canary still trips under a path-only `ignore`; a binary, cgroup, uid, tgid, or container `ignore` still suppresses it. `hook: write` also matches LSM `file_permission` (rewrite). Rename deny checks the destination as well as the source. Freeze and deny stay off by default.

## Area presets

`--area NAME` compiles a built-in area into those same hook / selector / action rules. Repeat it to combine areas. Compiled rules are appended after `--policy`, so a rule in the file matches first. No `--area` and no `--policy` still scores every regular file and freezes nobody. The presets name observe actions only (`score` and `ignore`). They do not name `deny` or `freeze`, and selecting an area does not turn those flags on.

```bash
sudo ./entropy-guard --area documents --area etc --area service-data --area scratch
./entropy-guard policy --area documents --area scratch
sudo ./entropy-guard --policy examples/areas.yaml   # the same compiled rules
```

| Area | What it compiles to |
|------|---------------------|
| `documents` (alias `home`) | `score` `/home` and `/root`, hook `any`. Desktop document directories sit under `/home`. A write window still carries magic flips; rewrites and canaries are on that same hook. |
| `etc` (alias `/etc`) | `ignore` `/etc/update-motd.d` (path-only) and binaries under `/etc/update-motd.d/`. `ignore` `/usr/bin/apt`, `apt-get`, and `dpkg` only when the path is also under `/etc`. Then `score` `/etc`. |
| `service-data` (alias `service`) | `ignore` postgres, mysql, mariadb, and redis data directories when the writer is that service's binary. Postgres compiled from `/usr/lib/postgresql/` is also selected by container cgroup scope (`libpod-`, `docker-`, `cri-containerd-`, `containerd-`, `crio-`) plus that binary and `/var/lib/postgresql`. The host rule has no cgroup selector. A different binary writing the data directory still scores. |
| `scratch` | `ignore` `/tmp`, `/var/tmp`, `/run`, `/dev/shm`, `/var/cache`, and `/var/log`. Path-only, so a canary under those trees still trips. |

Compile order is scratch, service data, `/etc`, then documents, whatever order the flags were given. First match wins, so a scratch ignore is not hidden by a later score. Container identity on this host is a cgroup label. There is no Kubernetes namespace, pod, or workload selector. An exact container id stays a `container:` field in a policy file. `/tmp` does not match `/tmp2`. `/usr/lib/postgresql` does not match `/usr/lib/postgresql-other`. `--scope` is still the older path and process allowlist; area presets do not replace it.

## Telemetry

JSONL and journald stay the source of truth (one object per window, magic flip, score, canary, freeze). Window, LSM, score, and canary lines carry `exe` and `ppid` when the process cache knows them. Ledger records go to `ledger.jsonl`. The in-memory view is for a human or a scraper on the same machine, and it is not written to disk on the write path:

- counters: windows, canary trips, freezes dry-run vs real vs allowlisted, magic flips, warns, actions, ring-buffer drops, unread ring bytes, process-cache size, ledger events by op
- container identity: `bpf_get_current_cgroup_id` on each window and LSM event. Userspace maps docker, podman (rootful and rootless `user@UID.service/.../libpod-<id>.scope`), and containerd/crio scopes to an id, name, and image (cached). The parser walks **up** from the leaf, so `.../libpod-<id>.scope/container` and a k8s pod slice with a nested container scope still resolve. JSONL carries `cgroup_id`, `container_id`, `container_name`, `container_image`, `uid_ns`, and `in_userns`. `uid` is the init-namespace uid from the kernel; `uid_ns` is that uid through `/proc/<pid>/uid_map`; `in_userns` is 1 when `cred->user_ns` is not the init user namespace. `/status` prints container lines. Prometheus adds `entropy_guard_container_windows_total` for eight containers; a new id replaces the slot with the fewest windows. Existing tgid series are unchanged. A bare 64-hex cgroupfs leaf under `docker/`, `kubepods/`, or `crio` is a container id. `uid_ns` is 0 in the BPF event and filled in userspace.
- top hot tgids (entropy max, then magic flips, then actions): comm, binary path, parent tgid, parent binary, uid, cgroup, latest entropy, warn and action counts, magic-flip count, open and read-then-overwrite counts from the latest window. Container id, name, and image are labels when the writer is in a container. Host cgroup stays on the line either way
- the allowlist or policy rule that last matched that tgid (`match=policy:name` or `match=allow-comm:name`, plus `allow=` when a policy rule and an allowlist both matched). `inert=1` means a named `deny` or `freeze` did not run. Freeze and deny stay off unless the daemon was started with those flags
- last ledger ops for those tgids (`ledger tgid= op= inode= path=`), basename only, one retained line per op. The global `ledger_example` lines keep the path the ledger stored
- ring-buffer drops and lag on `/status`
- up to 8 recent windows per tgid (`idx` 0 is oldest): entropy max, bytes, writes, magic flips, opens, reads. Open and read interest is folded into the tgid window. It is not a second ring-buffer record
- last few magic-flip examples (tgid, inode, from, to)

Prometheus names look like `entropy_guard_windows_total`, `entropy_guard_high_entropy_windows_total` (threshold `--high-entropy-bits`, default **7.0** millibits 7000 — not 7.5; a 256-byte sample of random data typically sits around 7.1–7.5 and only hits 8.000 if every byte value appears once), `entropy_guard_tgid_score` and `entropy_guard_container_score` (gauges 0–100, top eight), `entropy_guard_freezes_denied_total{reason=}`, `entropy_guard_ringbuf_drops_total`, `entropy_guard_ringbuf_lag_bytes` (**gauge**), `entropy_guard_uptime_seconds`, `entropy_guard_last_update_timestamp_seconds`, `entropy_guard_metrics_last_scrape_timestamp_seconds`, `entropy_guard_proc_cache_entries`, `entropy_guard_ledger_events_total` (and rewrite/rename/unlink/canary/open/read_overwrite/mmap counters), `entropy_guard_ledger_tgid_ops` (top eight tgids), and `entropy_guard_tgid_series_entropy_max_mbit{tgid,comm,idx}` with `idx` 0 oldest, plus `entropy_guard_tgid_series_opens` and `entropy_guard_tgid_series_reads` on the same labels. Label cardinality for those series is capped at eight. Paths and inodes are not metric labels. The ring keeps 32 tgids. A second emit of the same window (the escalate re-emit) updates that series point instead of counting it twice, and the score for that window is replaced rather than added. `/metrics` is served on its own thread with short read and write deadlines, so a client that stops reading cannot stall the ring-buffer loop.

## Canary files (decoys)

`--canary-dir PATH` (repeatable) plants distinctive decoys, not documents:

- Names: `Invoice-<8–16 hex>.pdf`, `Meeting-notes-<hex>.docx`, `IMG_<hex>.jpg`, plus the older `.eg-canary-<hex>-DO-NOT-TOUCH.egcanary`
- Bodies start like the type they pretend to be (`%PDF-1.4`, a zip local header, or a JPEG SOI)
- Mode `0644`, owned by the directory owner
- `--canary-count N` per directory (default **2**)

entropy-guard records inode and the kernel device id (`major << 20 | minor`, not the glibc `st_dev` encoding). A hit is the same inode and either the same device or the same basename. When the process may use fanotify, a close or modify also records the writer tgid. Otherwise inotify and stat still trip the path, and the tgid may be 0 until an LSM event names it. A path trip with a tgid scores that tgid. Files are created and snapshotted first; watches are armed afterwards, and events from the daemon tgid are ignored, so startup does not trip the decoys. Files are removed on process exit.

A canary overrides a comm-only ignore. An exe or cgroup ignore, and `--allow-container` ignore, still suppress the trip, and `nofreeze` still means no `SIGSTOP`. The write hook records the tgid that wrote a canary inode, so an inotify path trip can name that tgid. LSM `mmap_file` also names a writable shared map of a canary. A mere `file_open` of a decoy does not trip and does not record that opener as the writer. `splice` can still leave tgid 0 when the path never enters `vfs_write`.

Put canaries in directories Rob actually cares about (home, documents), not only `/tmp`, so a real encryptor would hit them. They are decoys; do not store secrets in them. Indexers that rewrite files in those dirs can false-trip — start without `--freeze`.

```bash
sudo ./entropy-guard --canary-dir /home/rob/Documents --canary-dir /tmp
# benign trip check (other shell):  echo x >> /home/rob/Documents/Invoice-*.pdf
```

## Freeze / scoped deny

Without `--freeze`, an action or canary logs `freeze mode=dry_run` (what *would* have been stopped). `--freeze` is refused unless this process is in the init PID namespace. With `--freeze`:

- `SIGSTOP` via a pidfd, after checking `/proc/<tgid>/stat` starttime before and after the open. A mismatch means the pid was reused and is not signaled.
- Never stop pid 1, the daemon, its parents, `sshd`, `systemd*`, or a display server (`Xorg`, `gnome-shell`, `kwin_wayland`, and the same short list). Those log `mode=protected` and are not counted as a freeze.
- `--cgroup-freeze`: write `cgroup.freeze` on the **container's own** cgroup (the `libpod-`, `docker-`, `containerd-`, or `crio-` scope, walking up from a nested `container` child, or a bare 64-hex cgroupfs leaf). At freeze time the daemon re-reads `/proc/<tgid>/cgroup` and writes only if that leaf is still the container and `cgroup.procs` lists the tgid. A failed or empty parse leaves the pidfd stop as the only action. The daemon does not create a cgroup or move `cgroup.procs`. Root, `user@.service`, `session-*.scope`, `system.slice`, `user.slice`, `init.scope`, `machine.slice`, and `user-UID.slice` are refused; the pidfd stop still runs when `--freeze` is set. A dry-run log names the target (`pid:N` and, when allowed, `cgroup:/sys/fs/cgroup/...`). Aggregate action uses that cgroup, or the parent tgid. Paths actually frozen are recorded in `/run/entropy-guard.frozen` and thawed on the next start. `entropy-guard thaw TGID` writes `0` to that `cgroup.freeze` and sends `SIGCONT`.
- `--freeze-deny`: with `--freeze`, insert that tgid into the deny map for 60 seconds. Without `--freeze`, log dry-run and do not deny. Not blanket deny, and not a single slot.
- `entropy-guard thaw TGID` sends `SIGCONT` the same way (pidfd + starttime). On exit the daemon thaws every tgid it actually stopped. A reused pid is left alone. Task exit, or a starttime change on the same tgid, clears the score and the deny entry.

The daemon skips its own tgid only. `comm=entropy-guard` is not a skip. A process allowlisted as `ignore` or `nofreeze` logs `freeze mode=allowlist` and is not stopped. That counter is `freezes_allowlisted`, separate from dry-run.

## Safe tuning workflow

1. **Observe.** `sudo ./entropy-guard` (and optional `--canary-dir`). No freeze. Watch windows vs `kind=score` warn lines on normal work (`dd` urandom will look hot; that is expected). `entropy-guard status` and `http://127.0.0.1:9108/` show the same hot tgids without tailing the log.
2. **Scope.** When the study is done and the box is a workstation, add `--scope workstation` or `--config examples/workstation.conf`. Confirm `/tmp` drops out of the windows and a canary under `/tmp` still trips. Put browsers on `nofreeze` before you ever pass `--freeze`.
3. **Thresholds.** Raise `--score-warn` / `--score-action`, or drop `--weight-magic` / other weights, until benign jobs stay below action. A single re-encode should log `kind=magic` and stay under action. Confirm a canary write logs `kind=canary` and a dry-run freeze.
4. **`--freeze`.** Only after dry-run looks right. Optionally `--cgroup-freeze` and/or `--freeze-deny`. Policy `deny` stays inert until `--lsm-deny` (or `--freeze-deny` with `--freeze`). Trial protection on a throwaway VM, not the workstation. Still never run ransomware samples; benign checks are `dd`, a canary touch, `mv file file.enc` for `rename_ext`, and overwriting a small PDF with high-entropy bytes at offset 0 for a magic flip.

The daemon skips its own kernel `tgid` in both eBPF and userspace, so logging JSONL to a regular file does not recurse. The skip value is the init-namespace tgid from BPF (`getpid()` can differ in a pid namespace). A process that sets its `comm` to `entropy-guard` is not skipped.

Ctrl-C detaches and exits. Nothing is pinned to bpffs.

### Benign smoke test (no malware)

In another shell, while the daemon is running:

```bash
dd if=/dev/urandom of=/tmp/eg-high bs=4096 count=2
dd if=/dev/zero    of=/tmp/eg-low  bs=4096 count=2
```

`/dev/urandom` on a 256-byte sample is **high**. The plug-in Shannon estimator on 256 bytes is biased low: 8.000 only if all 256 values appear once; random data typically lands around **7.1–7.5** bits/byte. Thresholds (`--entropy-max-bits`, `--high-entropy-bits`) default to **7.0**, not 7.5, so those windows still count. `/dev/zero` is **0.0**. There is a `scripts/smoke.sh` wrapper (`make smoke`). It skips (exit 0) without BTF or root rather than hanging CI.

Do **not** run ransomware samples.

## Entropy sketch

On each `vfs_write` to a regular file, count bytes/writes. When the sampling policy selects that write:

1. Copy `min(count, 256)` bytes from the user buffer (`bpf_probe_read_user`).
2. Histogram the sample (256 buckets, per-CPU scratch map).
3. Shannon entropy \(H = \log_2 n - \sum c_i \log_2(c_i) / n\) in Q16.16, reported as millibits/byte (`7.984` → `7984`).
4. Fold that sample into the calling tgid's current window; escalate that tgid if it is ≥ `--escalate-bits`.

This is a **cheap sketch of the sample**, not a cryptographic test and not entropy of the whole write. Do not raise the high-entropy window threshold to 7.5 expecting urandom-like 256-byte samples to pass it.

## Layout

```
README.md
Makefile
src/bpf/entropy.bpf.c     # CO-RE fentry + per-tgid windows, scope, magic
src/bpf/entropy.h         # shared window event + sample_cfg
src/bpf/sample.h          # Shannon sample/escalate policy (probe + tests)
src/bpf/shannon.h         # histogram + Q16.16 Shannon (probe + tests)
src/bpf/magic.h           # header classify + flip decision (probe + tests)
src/bpf/scope.h           # path/process allowlist match (probe + tests)
src/bpf/proc.h            # exec/fork/exit identity record
src/bpf/lsm.bpf.c         # BPF LSM observe-only unless scoped deny is flagged; open/mmap never deny
src/bpf/lsm.h             # LSM event / config
src/bpf/lsm_policy.h      # compiled policy maps for in-kernel deny
src/bpf/log2_q16.h        # Q16.16 log2 table
src/userspace/entropy-guard.c
src/userspace/lsm-attach.c
src/userspace/lsm-attach.h
src/userspace/score.h        # rolling behaviour score (userspace)
src/userspace/agg.h          # container/parent/session score rollup
src/userspace/scope_parse.h  # CLI/config/workstation scope
src/userspace/scope_load.c   # copy scope maps into the BPF object
src/userspace/telemetry.h    # in-memory series + Prometheus text
src/userspace/metrics.c      # localhost dashboard, /metrics, /status, JSONL and ledger tails
src/userspace/dashboard.c    # loopback HTML and bounded log tails
src/userspace/canary.c       # decoy files + inode/path watch
src/userspace/canary.h
src/userspace/freeze.c       # SIGSTOP + optional container cgroup.freeze
src/userspace/freeze.h
src/userspace/cgroup_path.h  # container cgroup parse + freeze refusal
src/userspace/container.h    # cgroup id → id/name/image cache
src/userspace/uidns.h        # /proc uid_map
src/userspace/proc_cache.c   # process identity cache
src/userspace/ledger.c       # observe-only file ledger
src/userspace/policy.c       # host policy parse, inode bind, first-match
src/userspace/policy.h
src/userspace/iov_sample.h   # first-segment vectored-write sample
src/userspace/tgid_window.h  # per-tgid count/mean/max (tests)
examples/workstation.conf    # opt-in desktop scope (same as --scope workstation)
examples/server.conf         # opt-in server scope (same as --scope server)
examples/policy.yaml         # opt-in host policy (hook / selector / action)
examples/areas.yaml          # area presets compiled to that policy
tests/check.h
tests/test_shannon.c
tests/test_window.c
tests/test_sample.c
tests/test_score.c
tests/test_canary.c
tests/test_freeze.c
tests/test_magic.c
tests/test_scope.c
tests/test_cgroup.c
tests/test_pwritev2.c
tests/test_telemetry.c
tests/test_bpf_load.c
tests/test_proc.c
tests/test_ledger.c
tests/test_dashboard.c
tests/test_metrics.c
tests/test_policy.c
scripts/embed.py
scripts/smoke.sh          # attach smoke; needs BTF + root
scripts/smoke-podman.sh   # dry-run podman smoke; skips if podman is missing
scripts/smoke-lsm.sh      # LSM observe + scoped deny; needs BPF LSM
```
