#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
# Benign attach smoke: high-entropy (/dev/urandom) vs low-entropy (/dev/zero).
# Full attach needs BTF (/sys/kernel/btf/vmlinux) and root (or CAP_BPF + CAP_PERFMON).
# Unit tests do not attach: make test. Never run ransomware samples.
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
BIN="${ROOT}/entropy-guard"
JSONL="$(mktemp /tmp/entropy-guard-smoke.XXXXXX.jsonl)"
ERR="$(mktemp /tmp/entropy-guard-smoke.XXXXXX.err)"
LOGDIR="$(mktemp -d /tmp/entropy-guard-smoke.XXXXXX.d)"
HIGH="$(mktemp /tmp/entropy-guard-high.XXXXXX)"
LOW="$(mktemp /tmp/entropy-guard-low.XXXXXX)"
SUDO=()

cleanup() {
	if [[ -n "${PID:-}" ]]; then
		"${SUDO[@]}" kill "${PID}" 2>/dev/null || kill "${PID}" 2>/dev/null || true
		wait "${PID}" 2>/dev/null || true
	fi
	rm -f "${JSONL}" "${ERR}" "${HIGH}" "${LOW}"
	rm -rf "${LOGDIR}"
}
trap cleanup EXIT

if [[ ! -x "${BIN}" ]]; then
	echo "build first: make" >&2
	exit 1
fi

if [[ ! -e /sys/kernel/btf/vmlinux ]]; then
	echo "SKIP: no /sys/kernel/btf/vmlinux (full attach needs BTF + root)" >&2
	echo "Userspace suite still runs: make test" >&2
	exit 0
fi

if [[ "$(id -u)" -eq 0 ]]; then
	SUDO=()
elif sudo -n true 2>/dev/null; then
	SUDO=(sudo)
else
	echo "SKIP: full attach needs root (or CAP_BPF + CAP_PERFMON) and BTF" >&2
	echo "Userspace suite still runs: make test" >&2
	exit 0
fi

"${SUDO[@]}" "${BIN}" --quiet --no-journal --jsonl - --log-dir "${LOGDIR}" --window-ms 200 >"${JSONL}" 2>"${ERR}" &
PID=$!
sleep 1
if ! kill -0 "${PID}" 2>/dev/null; then
	echo "daemon exited; stderr:" >&2
	cat "${ERR}" >&2
	exit 1
fi

dd if=/dev/urandom of="${HIGH}" bs=4096 count=2 status=none
dd if=/dev/zero of="${LOW}" bs=4096 count=2 status=none
sync
sleep 1

if ! grep -q '"comm":"dd"' "${JSONL}"; then
	echo "no dd windows captured; attach/load likely failed:" >&2
	cat "${ERR}" >&2
	exit 1
fi

echo "captured windows (dd only):"
grep '"comm":"dd"' "${JSONL}" || true
echo "smoke: ok (urandom sample is high, typically ~7.0–8.0 bits/byte; /dev/zero is 0.0)"
