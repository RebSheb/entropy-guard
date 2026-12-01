#!/usr/bin/env bash
# Benign smoke: high-entropy (/dev/urandom) vs low-entropy (/dev/zero) writes.
# Never run ransomware samples.
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
BIN="${ROOT}/entropy-guard"
JSONL="$(mktemp /tmp/entropy-guard-smoke.XXXXXX.jsonl)"
ERR="$(mktemp /tmp/entropy-guard-smoke.XXXXXX.err)"
HIGH="$(mktemp /tmp/entropy-guard-high.XXXXXX)"
LOW="$(mktemp /tmp/entropy-guard-low.XXXXXX)"

cleanup() {
	if [[ -n "${PID:-}" ]]; then
		sudo -n kill "${PID}" 2>/dev/null || kill "${PID}" 2>/dev/null || true
		wait "${PID}" 2>/dev/null || true
	fi
	rm -f "${JSONL}" "${ERR}" "${HIGH}" "${LOW}"
}
trap cleanup EXIT

if [[ ! -x "${BIN}" ]]; then
	echo "build first: make" >&2
	exit 1
fi

sudo -n true 2>/dev/null || { echo "need passwordless sudo (or run this script as root)" >&2; exit 1; }

sudo "${BIN}" --quiet --jsonl - --max-events 40 >"${JSONL}" 2>"${ERR}" &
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
	echo "no dd events captured; attach/load likely failed:" >&2
	cat "${ERR}" >&2
	exit 1
fi

echo "captured events (dd only):"
grep '"comm":"dd"' "${JSONL}" || true
echo "smoke: ok (urandom sample is high, typically ~7.0–8.0 bits/byte; /dev/zero is 0.0)"
