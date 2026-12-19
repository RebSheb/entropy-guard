/* SPDX-License-Identifier: Dual BSD/GPL
 *
 * Observe-only file ledger: {tgid, inode, dev, path, op} on rewrite,
 * rename, unlink, canary, open, read-then-overwrite, and mmap.
 * Nothing here restores files or blocks writes.
 *
 * Copyright (c) 2026. All rights reserved. Personal project; not open source.
 */

#ifndef ENTROPY_GUARD_LEDGER_H
#define ENTROPY_GUARD_LEDGER_H

#include <stdio.h>
#include <stdint.h>

#include "lsm.h"

#define LEDGER_PATH_LEN 96
#define LEDGER_RECENT 64
#define LEDGER_TOP 8
#define LEDGER_TGIDS 32

enum ledger_op {
	LEDGER_OP_REWRITE = 1,
	LEDGER_OP_RENAME = 2,
	LEDGER_OP_UNLINK = 3,
	LEDGER_OP_CANARY = 4,
	LEDGER_OP_OPEN = 5,
	LEDGER_OP_READ_OVERWRITE = 6,
	LEDGER_OP_MMAP = 7,
};

struct ledger_ent {
	__u64 ktime_ns;
	__u64 inode;
	__u32 tgid;
	__u32 dev;
	__u8 op;
	__u8 _pad[3];
	char path[LEDGER_PATH_LEN];
	char path2[LEDGER_PATH_LEN]; /* rename destination, else empty */
};

struct ledger_tgid {
	__u32 tgid;
	__u32 n;
	char comm[16];
	__u8 in_use;
};

struct ledger {
	struct ledger_ent recent[LEDGER_RECENT];
	unsigned head;
	unsigned nrecent;
	struct ledger_tgid tgids[LEDGER_TGIDS];
	__u64 rewrites;
	__u64 renames;
	__u64 unlinks;
	__u64 canaries;
	__u64 opens;
	__u64 read_overwrites;
	__u64 mmaps;
	__u64 total;
	FILE *fp;
};

void ledger_init(struct ledger *l);
int ledger_open(struct ledger *l, const char *path);
void ledger_close(struct ledger *l);

const char *ledger_op_name(__u8 op);

/* Record one event. path may be a basename. Returns 0 on success. */
int ledger_note(struct ledger *l, __u32 tgid, __u64 inode, __u32 dev,
		const char *path, const char *path2, __u8 op, __u64 ktime_ns,
		const char *comm);

int ledger_from_lsm(struct ledger *l, const struct lsm_event *e);

unsigned ledger_top(const struct ledger *l, struct ledger_tgid *out,
		    unsigned cap);

#endif /* ENTROPY_GUARD_LEDGER_H */
