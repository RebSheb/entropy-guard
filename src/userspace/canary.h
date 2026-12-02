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
};

void canary_set_init(struct canary_set *set);

/* Distinctive decoy basename: .eg-canary-<hex>-DO-NOT-TOUCH.egcanary */
int canary_name_is_ours(const char *path);

/* Match LSM inode+dev. Returns pointer or NULL. Also records last_tgid. */
struct canary *canary_match_inode(struct canary_set *set, __u64 ino, __u32 dev,
				  __u32 tgid);

int canary_add_dir(struct canary_set *set, const char *dir, unsigned count);

void canary_teardown(struct canary_set *set);

/* Stat + inotify. Returns first newly tripped canary, or NULL. */
struct canary *canary_poll_path(struct canary_set *set);

#endif /* ENTROPY_GUARD_CANARY_H */
