#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
# Benign LSM smoke: observe-only attach, then a scoped --lsm-deny tgid.
# Never run ransomware samples.
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
BIN="${ROOT}/entropy-guard"
JSONL="$(mktemp /tmp/entropy-guard-lsm.XXXXXX.jsonl)"
ERR="$(mktemp /tmp/entropy-guard-lsm.XXXXXX.err)"
TARGET="$(mktemp /tmp/entropy-guard-lsm-target.XXXXXX)"
RENAMED="${TARGET}.renamed"
PID=""

cleanup() {
	if [[ -n "${PID:-}" ]]; then
		sudo -n kill "${PID}" 2>/dev/null || kill "${PID}" 2>/dev/null || true
		wait "${PID}" 2>/dev/null || true
	fi
	rm -f "${JSONL}" "${ERR}" "${TARGET}" "${RENAMED}"
}
trap cleanup EXIT

if [[ ! -x "${BIN}" ]]; then
	echo "build first: make" >&2
	exit 1
fi

sudo -n true 2>/dev/null || { echo "need passwordless sudo (or run this script as root)" >&2; exit 1; }

# --- observe-only: writes must succeed; LSM events should appear ---
sudo "${BIN}" --quiet --no-journal --no-file --jsonl - --lsm-every >"${JSONL}" 2>"${ERR}" &
PID=$!
sleep 1
if ! kill -0 "${PID}" 2>/dev/null; then
	echo "daemon exited; stderr:" >&2
	cat "${ERR}" >&2
	exit 1
fi
if ! grep -q "LSM: attached file_permission, inode_unlink, inode_rename, file_open, mmap_file (observe-only" "${ERR}"; then
	echo "LSM did not attach; stderr:" >&2
	cat "${ERR}" >&2
	exit 1
fi

echo observe-ok >"${TARGET}"
# Same-process read then overwrite, then a writable shared mmap.
python3 - "${TARGET}" <<'PY'
import mmap, os, sys
p = sys.argv[1]
with open(p, "r") as f:
    f.read()
with open(p, "w") as f:
    f.write("observe-overwrite\n")
fd = os.open(p, os.O_RDWR)
mm = mmap.mmap(fd, 0, mmap.MAP_SHARED, mmap.PROT_READ | mmap.PROT_WRITE)
mm[0] = mm[0]
mm.close()
os.close(fd)
PY
mv "${TARGET}" "${RENAMED}"
rm -f "${RENAMED}"
sleep 1

sudo -n kill "${PID}" 2>/dev/null || kill "${PID}" 2>/dev/null || true
wait "${PID}" 2>/dev/null || true
PID=""

if ! grep -q '"kind":"lsm"' "${JSONL}"; then
	echo "no LSM events captured; stderr:" >&2
	cat "${ERR}" >&2
	exit 1
fi
if ! grep -q '"op":"file_permission"' "${JSONL}"; then
	echo "missing file_permission event" >&2
	grep '"kind":"lsm"' "${JSONL}" || true
	exit 1
fi
if ! grep -q '"op":"file_open"' "${JSONL}"; then
	echo "missing file_open event" >&2
	grep '"kind":"lsm"' "${JSONL}" || true
	exit 1
fi
if ! grep -q '"op":"read_overwrite"' "${JSONL}"; then
	echo "missing read_overwrite event" >&2
	grep '"kind":"lsm"' "${JSONL}" || true
	exit 1
fi
if ! grep -q '"op":"mmap_file"' "${JSONL}"; then
	echo "missing mmap_file event" >&2
	grep '"kind":"lsm"' "${JSONL}" || true
	exit 1
fi
if ! grep -q '"op":"inode_rename"' "${JSONL}"; then
	echo "missing inode_rename event" >&2
	grep '"kind":"lsm"' "${JSONL}" || true
	exit 1
fi
if ! grep -q '"op":"inode_unlink"' "${JSONL}"; then
	echo "missing inode_unlink event" >&2
	grep '"kind":"lsm"' "${JSONL}" || true
	exit 1
fi
if grep -q '"denied":1' "${JSONL}"; then
	echo "observe-only run returned denied=1; -EPERM should be off" >&2
	exit 1
fi

echo "observe-only LSM events:"
grep '"kind":"lsm"' "${JSONL}" | head -n 20 || true

# --- scoped deny: tgid from LSM logs (kernel tgid, not getpid() in a pid ns) ---
WORKDIR="$(mktemp -d /tmp/entropy-guard-lsm-deny.XXXXXX)"
TARGET="${WORKDIR}/target"
python3 -c '
import os, sys, time, errno
d = sys.argv[1]
target = os.path.join(d, "target")
open(os.path.join(d, "ready"), "w").write("1")
for name in ("go1", "go2"):
    for _ in range(80):
        if os.path.exists(os.path.join(d, name)):
            break
        time.sleep(0.05)
    else:
        sys.exit(3)
    try:
        with open(target, "wb") as f:
            f.write(b"EGDENY" + name.encode())
    except OSError as e:
        sys.exit(1 if e.errno == errno.EPERM else 2)
sys.exit(0)
' "${WORKDIR}" &
HELPER=$!
for _ in $(seq 40); do
	[[ -f "${WORKDIR}/ready" ]] && break
	sleep 0.05
done

: >"${JSONL}"
sudo "${BIN}" --quiet --no-journal --no-file --jsonl - --lsm-every >"${JSONL}" 2>"${ERR}" &
PID=$!
sleep 1
if ! kill -0 "${PID}" 2>/dev/null; then
	echo "observe daemon for deny-discover exited; stderr:" >&2
	cat "${ERR}" >&2
	kill "${HELPER}" 2>/dev/null || true
	exit 1
fi
touch "${WORKDIR}/go1"
for _ in $(seq 40); do
	[[ -f "${TARGET}" ]] && break
	sleep 0.05
done
INODE="$(stat -c %i "${TARGET}" 2>/dev/null || true)"
for _ in $(seq 40); do
	grep -q "\"inode\":${INODE}" "${JSONL}" && break
	sleep 0.05
done
sudo -n kill "${PID}" 2>/dev/null || kill "${PID}" 2>/dev/null || true
wait "${PID}" 2>/dev/null || true
PID=""

HTGID="$(python3 -c '
import json,sys
path, ino = sys.argv[1], int(sys.argv[2])
tgid=""
with open(path, encoding="utf-8") as f:
    for line in f:
        try:
            o=json.loads(line)
        except json.JSONDecodeError:
            continue
        if o.get("kind")=="lsm" and o.get("op")=="file_permission" and o.get("inode")==ino:
            tgid=str(o.get("tgid",""))
print(tgid)
' "${JSONL}" "${INODE}")"
if [[ -z "${HTGID}" ]]; then
	echo "could not read kernel tgid from observe JSONL" >&2
	cat "${JSONL}" >&2
	kill "${HELPER}" 2>/dev/null || true
	exit 1
fi

: >"${JSONL}"
sudo "${BIN}" --quiet --no-journal --no-file --jsonl - --lsm-every --lsm-deny --lsm-deny-tgid "${HTGID}" >"${JSONL}" 2>"${ERR}" &
PID=$!
sleep 1
if ! kill -0 "${PID}" 2>/dev/null; then
	echo "deny daemon exited; stderr:" >&2
	cat "${ERR}" >&2
	kill "${HELPER}" 2>/dev/null || true
	exit 1
fi
touch "${WORKDIR}/go2"
set +e
wait "${HELPER}"
HRC=$?
set -e
sudo -n kill "${PID}" 2>/dev/null || kill "${PID}" 2>/dev/null || true
wait "${PID}" 2>/dev/null || true
PID=""
rm -rf "${WORKDIR}"

if [[ "${HRC}" -ne 1 ]]; then
	echo "expected helper write to fail with EPERM, rc=${HRC} (deny tgid=${HTGID})" >&2
	cat "${ERR}" >&2
	cat "${JSONL}" >&2
	exit 1
fi
if ! grep -q '"denied":1' "${JSONL}"; then
	echo "deny run produced no denied=1 LSM event" >&2
	cat "${JSONL}" >&2
	exit 1
fi

echo "smoke-lsm: ok (observe-only logs file_permission/open/overwrite/mmap/unlink/rename; scoped --lsm-deny returns EPERM)"
