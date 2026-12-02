/* SPDX-License-Identifier: Dual BSD/GPL
 *
 * Optional freeze of a kernel tgid: SIGSTOP and best-effort cgroup v2 freezer.
 * Off unless callers pass actually=true (--freeze).
 *
 * Copyright (c) 2026. All rights reserved. Personal project; not open source.
 */

#ifndef ENTROPY_GUARD_FREEZE_H
#define ENTROPY_GUARD_FREEZE_H

#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>

#ifndef __u32
typedef unsigned int __u32;
#endif

struct freeze_opts {
	bool enable; /* --freeze: actually SIGSTOP / cgroup freeze */
	bool cgroup; /* try cgroup v2 freezer in addition to SIGSTOP */
	__u32 skip_tgid; /* never freeze entropy-guard */
};

struct freeze_result {
	bool skipped_self;
	bool dry_run;
	int sigstop_err; /* 0 ok, else -errno (dry-run: 0) */
	int cgroup_err; /* 0 ok, -ENOTSUP if skipped, else -errno */
};

/* Returns 0 if a freeze was attempted or dry-run logged internally.
 * Fills *out. Does not freeze skip_tgid. */
int freeze_tgid(const struct freeze_opts *opts, __u32 tgid, const char *comm,
		struct freeze_result *out);

#endif /* ENTROPY_GUARD_FREEZE_H */
