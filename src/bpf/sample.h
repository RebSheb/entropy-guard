/* SPDX-License-Identifier: Dual BSD/GPL
 *
 * Decide whether this vfs_write should run the 256-byte Shannon sketch.
 * Shared by the CO-RE probe and userspace tests.
 *
 * Default (balanced): first K writes, first write to new inodes (capped),
 * every Nth other write, then every write on that tgid after a hot sample.
 * --profile detect / --sample-all scores every write. --profile perf thins N.
 */

#ifndef ENTROPY_GUARD_SAMPLE_H
#define ENTROPY_GUARD_SAMPLE_H

#include "entropy.h"

#ifndef __always_inline
#define __always_inline inline __attribute__((always_inline))
#endif

static __always_inline struct entropy_sample_cfg entropy_sample_cfg_balanced(void)
{
	struct entropy_sample_cfg c = {
		.first_k = ENTROPY_DEFAULT_FIRST_K,
		.inode_cap = ENTROPY_DEFAULT_INODE_CAP,
		.every_n = ENTROPY_DEFAULT_EVERY_N,
		.escalate_mbit = ENTROPY_DEFAULT_ESCALATE_MBIT,
		.sample_all = 0,
		._pad = 0,
	};

	return c;
}

static __always_inline struct entropy_sample_cfg entropy_sample_cfg_detect(void)
{
	struct entropy_sample_cfg c = entropy_sample_cfg_balanced();

	c.sample_all = 1;
	c.every_n = 1;
	return c;
}

static __always_inline struct entropy_sample_cfg entropy_sample_cfg_perf(void)
{
	struct entropy_sample_cfg c = {
		.first_k = 1,
		.inode_cap = 8,
		.every_n = 32,
		.escalate_mbit = 6500, /* 6.500 bits/byte */
		.sample_all = 0,
		._pad = 0,
	};

	return c;
}

/*
 * writes_before: window write count *before* this write is counted.
 * new_inode: 1 if this inode was newly recorded in the window.
 * unique_after: unique_inodes after noting this inode.
 * escalated: tgid already crossed escalate_mbit this/next window.
 */
static __always_inline int entropy_should_sample(const struct entropy_sample_cfg *c,
						 __u32 writes_before,
						 int new_inode,
						 __u32 unique_after,
						 __u8 escalated)
{
	__u32 n;
	__u32 seq;

	if (!c)
		return 1;
	if (c->sample_all || escalated)
		return 1;
	if (c->first_k && writes_before < c->first_k)
		return 1;
	if (c->inode_cap && new_inode && unique_after > 0 &&
	    unique_after <= c->inode_cap)
		return 1;
	n = c->every_n;
	if (n == 1)
		return 1;
	if (n > 1) {
		seq = writes_before + 1;
		if (seq - (seq / n) * n == 0)
			return 1;
	}
	return 0;
}

#endif /* ENTROPY_GUARD_SAMPLE_H */
