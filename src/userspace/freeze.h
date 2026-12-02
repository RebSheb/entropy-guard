/* SPDX-License-Identifier: Dual BSD/GPL
 *
 * Optional freeze of a kernel tgid: pidfd SIGSTOP and best-effort cgroup v2
 * freezer. Off unless callers pass enable (--freeze). Refuses pid 1, the
 * daemon and its parents, and a small protected comm set. Refuses to run
 * outside the init PID namespace.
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
typedef unsigned long long __u64;
#endif

#define FREEZE_PROTECT_MAX 24
#define FREEZE_TRACK_MAX 32
#define FREEZE_DENY_SEC 60

struct freeze_opts {
	bool enable; /* --freeze: actually SIGSTOP / cgroup freeze */
	bool cgroup; /* try cgroup v2 freezer in addition to SIGSTOP */
	bool init_pidns; /* false: --freeze is refused */
	__u32 skip_tgid; /* never freeze this tgid (the daemon) */
	__u32 protected[FREEZE_PROTECT_MAX];
	int nprotected;
};

struct freeze_result {
	bool skipped_self;
	bool dry_run;
	bool refused;
	int sigstop_err; /* 0 ok, else -errno (dry-run / refused: 0) */
	int cgroup_err; /* 0 ok, -ENOTSUP if skipped, else -errno */
	const char *why; /* protected, pidns, reused, or NULL */
};

/* 1 if NStgid has a single id (this process is in the init pid namespace). */
int freeze_in_init_pidns(void);

/* Parse one NStgid line. Exposed for tests. */
int freeze_nstgid_line_is_init(const char *line);

/* Record pid 1, skip_tgid, and the parent chain. */
void freeze_arm(struct freeze_opts *opts);

/* /proc/<tgid>/stat field 22 (starttime ticks). 0 if unreadable. */
__u64 freeze_start_ticks(__u32 tgid);

/* 1 if comm is sshd, systemd*, or a display server. */
int freeze_comm_protected(const char *comm);

/* Returns 0. Fills *out. Does not signal skip_tgid, protected tasks, or a
 * tgid whose starttime changed (expect_start 0 reads it around the pidfd).
 */
int freeze_tgid(const struct freeze_opts *opts, __u32 tgid, const char *comm,
		__u64 expect_start, struct freeze_result *out);

/* SIGCONT via pidfd after a starttime check, and clear cgroup.freeze. */
int thaw_tgid(__u32 tgid, __u64 expect_start);

/* Resume every tgid this process actually stopped. */
void freeze_thaw_all(void);

/* Drop tracking for a tgid that exited. Does not signal a reused pid. */
void freeze_forget(__u32 tgid);

#endif /* ENTROPY_GUARD_FREEZE_H */
