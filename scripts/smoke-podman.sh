#!/bin/sh
# SPDX-License-Identifier: MIT
# Dry-run container smoke. Dummy files only. Does not pass --freeze.
# Exits 0 when podman is not installed so CI without a container runtime
# still passes; the checks below run only when podman works.
set -eu

if ! command -v podman >/dev/null 2>&1; then
	echo "smoke-podman: podman not installed; skipped"
	exit 0
fi

ROOT="$(CDPATH= cd -- "$(dirname "$0")/.." && pwd)"
BIN="${BIN:-$ROOT/entropy-guard}"
if [ ! -x "$BIN" ]; then
	echo "smoke-podman: $BIN missing (make entropy-guard first)" >&2
	exit 1
fi

WORKDIR="$(mktemp -d /tmp/eg-podman.XXXXXX)"
BIND="$WORKDIR/bind"
CANARY="$WORKDIR/canaries"
LOG="$WORKDIR/events.jsonl"
WATCH="$WORKDIR/hostwatch"
PID=""

cleanup() {
	if [ -n "$PID" ]; then
		kill "$PID" 2>/dev/null || true
		wait "$PID" 2>/dev/null || true
	fi
	podman rm -f eg-pg eg-web >/dev/null 2>&1 || true
	sudo -n podman rm -f eg-pg-root eg-web-root >/dev/null 2>&1 || true
	podman volume rm -f eg-pgdata >/dev/null 2>&1 || true
	sudo -n podman volume rm -f eg-pgdata-root >/dev/null 2>&1 || true
	rm -rf "$WORKDIR"
}
trap cleanup EXIT INT TERM

mkdir -p "$BIND" "$CANARY" "$WATCH"
printf 'dummy\n' >"$BIND/notes.txt"
printf 'dummy\n' >"$WATCH/host.txt"

run_one() {
	# $1 is "" for rootless or "sudo -n" for rootful.
	priv="$1"
	pgname="$2"
	webname="$3"
	vol="$4"
	$priv podman volume create "$vol" >/dev/null
	$priv podman run -d --name "$pgname" \
		-v "$vol":/var/lib/postgresql/data \
		-v "$BIND":/mnt/bind:Z \
		docker.io/library/postgres:16-alpine \
		>/dev/null
	$priv podman run -d --name "$webname" \
		-v "$BIND":/usr/share/nginx/html:Z \
		docker.io/library/nginx:alpine \
		>/dev/null
	# Own-layer file, named volume, and the host bind. Dummy bytes only.
	$priv podman exec "$pgname" sh -c \
		'head -c 4096 /dev/urandom > /tmp/dummy.bin && mv /tmp/dummy.bin /tmp/dummy.bin.locked'
	$priv podman exec "$pgname" sh -c \
		'head -c 4096 /dev/urandom > /var/lib/postgresql/data/dummy.bin'
	$priv podman exec "$webname" sh -c \
		'head -c 1024 /dev/urandom > /usr/share/nginx/html/dummy.txt && mv /usr/share/nginx/html/dummy.txt /usr/share/nginx/html/dummy.txt.locked'
	if $priv podman exec "$pgname" pgbench --version >/dev/null 2>&1; then
		$priv podman exec "$pgname" pgbench -i -s 1 postgres >/dev/null 2>&1 || true
	fi
	$priv podman rm -f "$pgname" "$webname" >/dev/null
	$priv podman volume rm -f "$vol" >/dev/null
}

# Unscoped daemon: canaries and a host-path watch. Dry-run (no --freeze).
# system.slice is not ignored: that inode would hide a rootful engine.
"$BIN" --no-metrics --quiet \
	--jsonl "$LOG" \
	--canary-dir "$CANARY" \
	--watch "$WATCH" \
	>/dev/null 2>"$WORKDIR/daemon.err" &
PID=$!
sleep 1
if ! kill -0 "$PID" 2>/dev/null; then
	echo "smoke-podman: daemon exited" >&2
	cat "$WORKDIR/daemon.err" >&2 || true
	exit 1
fi

run_one "" eg-pg eg-web eg-pgdata
if sudo -n true >/dev/null 2>&1; then
	run_one "sudo -n" eg-pg-root eg-web-root eg-pgdata-root || \
		echo "smoke-podman: rootful podman skipped" >&2
fi

kill "$PID" 2>/dev/null || true
wait "$PID" 2>/dev/null || true
PID=""
if ! grep -E '"container_id":"[0-9a-f]{12}' "$LOG" >/dev/null 2>&1; then
	echo "smoke-podman: nginx/postgres writes had no container_id" >&2
	exit 1
fi
echo "smoke-podman: dry-run finished (log $LOG)"
