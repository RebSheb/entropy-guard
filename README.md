# entropy-guard

entropy-guard is a Linux host filesystem monitor. It watches which process
touched which file, scores ransomware-like bursts, and keeps an observe-only
record of those operations. Shannon entropy of writes is one signal, alongside
rewrite, rename, unlink, magic-number flips, and decoy canary files.

**Default is observe and log only.** Behaviour scoring and canary trips always
log. `SIGSTOP`, cgroup freeze, and scoped LSM `-EPERM` stay off until you pass
explicit flags. Snapshot undo is not implemented.

Never test this with real ransomware. Use benign fixtures such as `dd` from
`/dev/urandom`, a canary touch, or an extension-changing rename. If you need a
live trial of freeze or deny, use an isolated throwaway VM.

## What it does

- Attaches `fentry/vfs_write` and `fentry/vfs_iter_write` and samples a fixed
  256-byte slice of selected writes.
- Computes a Shannon sketch in eBPF on that sample, then emits one window
  summary per thread group (default 1s).
- Attaches BPF LSM observe-only hooks for write permission, unlink, rename,
  open, read-then-overwrite, and writable shared mmap.
- Scores each tgid in userspace from entropy, write/inode rate, LSM events,
  magic flips, and canaries. Scores also roll up per container cgroup and
  per parent or session.
- Records `{tgid, inode, dev, path, op}` to a file ledger.
- Logs to journald, JSONL/text under `/var/log/entropy-guard/`, and stdout.
- Serves a loopback dashboard, `/metrics`, and `entropy-guard status` on
  `127.0.0.1:9108`.

## What it does not do

- Freeze or deny by default.
- Snapshot, restore, or write-block files.
- Shannon-score mmap stores, io_uring `write_iter`, or splice.
- Cover NFS/SMB-specific write paths.
- Run as a Kubernetes sensor. Container processes on the host are labelled
  by cgroup and container id.

Longer design notes live in [docs/design.md](docs/design.md).

## Requirements

To load and run:

- Linux **6.4+** in practice (`bpf_for` numeric iterators; fentry + ringbuf
  date to 5.8, `bpf_strncmp` to 5.17, `bpf_timer` to 5.15)
- `CONFIG_DEBUG_INFO_BTF=y` and `/sys/kernel/btf/vmlinux`
- `CONFIG_BPF_SYSCALL=y`; BPF JIT recommended
- **root**. `CAP_BPF` + `CAP_PERFMON` + `CAP_SYS_ADMIN` can load a log-only
  probe on some kernels.

BPF LSM is optional (`--no-lsm` skips it). Observe-only attach needs
`CONFIG_BPF_LSM=y` and `bpf` in `/sys/kernel/security/lsm`. Some kernels need
`lsm=...,bpf` on the cmdline, then a reboot.

```bash
grep CONFIG_DEBUG_INFO_BTF /boot/config-$(uname -r)
grep CONFIG_BPF_LSM /boot/config-$(uname -r)
ls /sys/kernel/btf/vmlinux
cat /sys/kernel/security/lsm          # 'bpf' present means LSM attach works
```

Build machine: `clang` with the BPF target, `make`, `python3` (embeds the
`.bpf.o`), `libbpf` + `libelf` + `zlib` + `libsystemd`.

The BPF object loads with clang 18 and clang 20 on a 6.12 kernel
(`tests/test_bpf_load`). Clang 21 and a 7.0 kernel were not part of that
check.

## Build

```bash
sudo apt install clang llvm make python3 libbpf-dev libelf-dev zlib1g-dev libsystemd-dev
make
```

Produces `./entropy-guard`. The BPF object is compiled with clang `-target bpf`
and embedded in the binary.

## Test

Userspace tests do not attach a probe. They are the default check.

```bash
make test
```

| Target | What it covers | Kernel / root |
|--------|----------------|---------------|
| `tests/test_shannon` | Shannon sketch vs zeros, repeating byte, unique 0..255 (8.000), 50/50 (1.000), LCG high-entropy fixture vs independent `log2` | no |
| `tests/test_window` | Per-tgid window math on fake per-write samples | no |
| `tests/test_sample` | Balanced/detect/perf policy: which writes get Shannon | no |
| `tests/test_score` | Rolling score math, decay, warn vs action, canary, container/parent aggregates | no |
| `tests/test_canary` | Distinctive name check, inode+dev match, temp-dir create does not self-trip | no |
| `tests/test_freeze` | Self-skip and dry-run (does not SIGSTOP other processes) | no |
| `tests/test_magic` | Header classify and flip rules | no |
| `tests/test_scope` | Watch/ignore prefixes, canary-under-ignore, deep paths, workstation/server presets | no |
| `tests/test_cgroup` | Container cgroup parse, freeze refusal, image/name allow rules, uid_map | no |
| `tests/test_pwritev2` | `pwritev2` of two iovecs; the sampler keeps the first 256 bytes of the first segment | no |
| `tests/test_telemetry` | Window series, Prometheus text, process-cache and ledger gauges | no |
| `tests/test_proc` | Process cache put/get, exit tombstone, `/proc` seed of self, slot cap | no |
| `tests/test_ledger` | Ledger ops, LSM mapping, JSONL durability | no |
| `tests/test_policy` | Host policy parse, first-match, inert deny/freeze, area presets | no |
| `tests/test_dashboard` | Dashboard HTML, JSONL and ledger tails; FIFO and symlink refused | no |
| `tests/test_metrics` | Loopback `/`, `/dashboard.json`, `/metrics`, `/status`, `/events`, `/ledger` | no |
| `tests/test_bpf_load` | `bpf_object__load` of the embedded CO-RE object. **No fentry attach.** | BTF + privilege; otherwise **SKIP** (exit 0) |
| `make smoke` / `scripts/smoke.sh` | Attach `fentry/vfs_write`, benign `dd` from `/dev/urandom` and `/dev/zero` | BTF **and** root. SKIP if missing |
| `make smoke-podman` / `scripts/smoke-podman.sh` | Dry-run podman checks. Skips with exit 0 when `podman` is missing | podman; does not pass `--freeze` |
| `scripts/smoke-lsm.sh` | Observe-only LSM events, then a scoped `--lsm-deny` tgid | BTF, root, and BPF LSM. Not required for `make test` |

`src/bpf/shannon.h` is the probe sketch, shared with tests.
`src/userspace/tgid_window.h` is the userspace window arithmetic used by tests.

Do not run ransomware samples.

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

`--jsonl PATH` appends one JSON object per record (`--jsonl -` writes JSONL to
stdout and skips text). `--max-events N` exits after N **windows**.
`--window-ms N` changes the per-tgid interval (default 1000). `--no-file`
skips `/var/log` (or `--log-dir`). `--no-journal` skips sd-journal.
`--no-lsm` skips BPF LSM attach. `--profile` / `--sample-*` /
`--escalate-bits` set Shannon density.

The daemon also listens on **127.0.0.1:9108** (loopback only). `--metrics
127.0.0.1:PORT` moves it; `--no-metrics` turns it off. A bind failure is a
warning; entropy logging continues. Requests whose `Host` is not loopback
are refused.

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

Ctrl-C detaches and exits. Nothing is pinned to bpffs.

### Sampling profiles

Default is **balanced**:

| Profile | `--profile` | Shannon when |
|---------|-------------|--------------|
| **balanced** (default) | `balanced` | first **2** writes in the window; first write to a **new inode** (cap **32**); every **16th** other write; then **every** write on that tgid after a sample ≥ **6.0** bits/byte |
| **detect** | `detect` or `--sample-all` | every `vfs_write` |
| **perf** | `perf` | first 1 write, 8 new inodes, every **32nd**, escalate at 6.5 |

```bash
sudo ./entropy-guard                           # balanced
sudo ./entropy-guard --profile detect
sudo ./entropy-guard --profile perf
sudo ./entropy-guard --sample-every 8 --escalate-bits 5.5
```

### Optional scope, policy, and canaries

Without these flags the daemon scores every regular file and freezes nobody.

```bash
sudo ./entropy-guard --scope workstation
sudo ./entropy-guard --scope server
sudo ./entropy-guard --config examples/workstation.conf
sudo ./entropy-guard --policy examples/policy.yaml
sudo ./entropy-guard --area documents --area etc --area service-data --area scratch
sudo ./entropy-guard --canary-dir /home/alice/Documents --canary-dir /tmp
# benign trip check (other shell):  echo x >> /home/alice/Documents/Invoice-*.pdf
```

Put canaries in directories you care about (home, documents), not only `/tmp`.
They are decoys; do not store secrets in them. Indexers that rewrite files in
those dirs can false-trip — start without `--freeze`.

### Freeze and deny stay off by default

Without `--freeze`, an action or canary logs `freeze mode=dry_run` (what
*would* have been stopped). `--freeze` is refused unless this process is in
the init PID namespace.

```bash
sudo ./entropy-guard                 # vfs_write entropy + LSM observe
sudo ./entropy-guard --no-lsm        # disable LSM attach entirely
# off-by-default deny, one kernel tgid only (the tgid= field in logs):
sudo ./entropy-guard --lsm-deny --lsm-deny-tgid 12345
# or scoped policy deny (still off unless --lsm-deny):
sudo ./entropy-guard --policy examples/policy.yaml --lsm-deny
# freeze only after dry-run looks right:
sudo ./entropy-guard --freeze
```

`--lsm-deny` without `--lsm-deny-tgid` is rejected unless the loaded policy
names a scoped `deny` rule. Blanket deny is refused. `--freeze-deny` without
`--freeze` stays dry-run. Policy `deny` and `freeze` names stay inert until
those flags are set.

LSM attach is best-effort. If the kernel lacks BPF LSM, the daemon prints a
hint and keeps `vfs_write` entropy.

### Safe tuning workflow

1. **Observe.** `sudo ./entropy-guard` (and optional `--canary-dir`). No
   freeze. `dd` from urandom will look hot; that is expected.
2. **Scope.** On a workstation, add `--scope workstation` or
   `--config examples/workstation.conf`. Put browsers on `nofreeze` before
   you ever pass `--freeze`.
3. **Thresholds.** Raise `--score-warn` / `--score-action`, or drop weights,
   until benign jobs stay below action.
4. **`--freeze`.** Only after dry-run looks right. Trial protection on a
   throwaway VM. Still never run ransomware samples.

### Benign smoke test

In another shell, while the daemon is running:

```bash
dd if=/dev/urandom of=/tmp/eg-high bs=4096 count=2
dd if=/dev/zero    of=/tmp/eg-low  bs=4096 count=2
```

`/dev/urandom` on a 256-byte sample is **high**. The plug-in Shannon estimator
on 256 bytes is biased low: 8.000 only if all 256 values appear once; random
data typically lands around **7.1–7.5** bits/byte. Thresholds default to
**7.0**, not 7.5. `/dev/zero` is **0.0**. `scripts/smoke.sh` (`make smoke`)
skips (exit 0) without BTF or root.

Do not run ransomware samples.

## Licence

Userspace, tests, scripts, examples, and documentation are under the MIT
Licence. See [LICENSE](LICENSE). Copyright (c) 2026 RebSheb.

The eBPF programs and the headers compiled into those objects use
`SPDX-License-Identifier: Dual MIT/GPL`, and each BPF object carries
`license = "Dual MIT/GPL"`. The kernel loader only attaches programs that
use GPL-only helpers when the object declares a GPL-compatible licence.
That declaration is a load rule for the verifier. Dual MIT/GPL is
GPL-compatible, so the objects still load. The project licence for the
repository is MIT.

There is no vendored third-party source in this tree. The daemon links
against system libraries (`libbpf`, `libelf`, `zlib`, `libsystemd`).

## Layout

```
LICENSE
README.md
docs/design.md
Makefile
src/bpf/                  # CO-RE fentry, LSM, shared sketches
src/userspace/            # loader, score, policy, dashboard, freeze
examples/                 # opt-in scope, policy, and area presets
tests/
scripts/
```
