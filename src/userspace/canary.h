/* SPDX-License-Identifier: Dual BSD/GPL
 *
 * Decoy canary files: distinctive names/content, inode tracking, path watch.
 *
 * Copyright (c) 2026. All rights reserved. Personal project; not open source.
 */

#ifndef ENTROPY_GUARD_CANARY_H
#define ENTROPY_GUARD_CANARY_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>

#include "lsm.h"

#define CANARY_MAX 32
#define CANARY_PATH_LEN 512
#define CANARY_MAGIC "EGCANARY1"
#define CANARY_NAME_MARK "eg-canary"
#define CANARY_SUFFIX ".egcanary"
#define CANARY_DEFAULT_COUNT 2

struct canary {
	char path[CANARY_PATH_LEN];
	__u64 ino;
	__u64 size;
	__u64 mtime_ns;
	__u32 dev;
	__u32 nlink;
	__u32 last_tgid;
	int wd;
	__u8 live;
	__u8 tripped;
	__u8 acted;
};

struct canary_set {
	struct canary items[CANARY_MAX];
	unsigned n;
	int inotify_fd;
	int fan_fd; /* FAN_CLOSE_WRITE/MODIFY; -1 if unavailable */
	__u32 skip_tgid; /* daemon tgid: creation and self-writes are not trips */
	__u8 armed; /* 1 after watches are installed (after files exist) */
};

void canary_set_init(struct canary_set *set);

/* Legacy .eg-canary-*.egcanary, or Invoice-/Meeting-notes-/IMG_ plus hex. */
int canary_name_is_ours(const char *path);

/* glibc st_dev -> kernel sb->s_dev (12-bit major, 20-bit minor). */
__u32 canary_kdev(unsigned long long dev);

/* Match inode. dev 0 is a wildcard. A basename match covers a dev mismatch
 * (st_dev vs sb->s_dev, or a rename event that carries the name).
 * Records last_tgid when tgid is non-zero.
 */
struct canary *canary_match_inode(struct canary_set *set, __u64 ino, __u32 dev,
				  __u32 tgid, const char *basename);

/* 1 when pid is the daemon (skip_tgid) or a thread of it. */
int canary_pid_is_self(const struct canary_set *set, __u32 pid);

int canary_add_dir(struct canary_set *set, const char *dir, unsigned count);

/* Install watches after every canary file has been created and snapshotted.
 * Drains creation events so the daemon does not trip itself.
 */
int canary_arm(struct canary_set *set);

void canary_teardown(struct canary_set *set);

/* Stat + inotify. Returns first newly tripped canary, or NULL.
 * Events from skip_tgid are ignored.
 */
struct canary *canary_poll_path(struct canary_set *set);

#endif /* ENTROPY_GUARD_CANARY_H */
