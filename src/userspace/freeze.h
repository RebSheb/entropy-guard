/* SPDX-License-Identifier: Dual BSD/GPL
 *
 * Optional freeze of a kernel tgid: pidfd SIGSTOP plus, when asked, the
 * container's own cgroup.freeze. Off unless callers pass enable (--freeze).
 * Refuses pid 1, the daemon and its parents, and a small protected comm set.
 * Refuses to run outside the init PID namespace. Refuses to freeze the root
 * cgroup, user@.service, a session scope, or a system slice.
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
	bool cgroup; /* also freeze a container cgroup, when one is named */
	bool init_pidns; /* false: --freeze is refused */
	__u32 skip_tgid; /* never freeze this tgid (the daemon) */
	__u32 protected[FREEZE_PROTECT_MAX];
	int nprotected;
	/* Relative cgroup path for this tgid. Empty: pidfd only. */
	char cgroup_path[256];
};

struct freeze_result {
	bool skipped_self;
	bool dry_run;
	bool refused;
	int sigstop_err; /* 0 ok, else -errno (dry-run / refused: 0) */
	int cgroup_err; /* 0 ok, -ENOTSUP if skipped, -EPERM if refused, else -errno */
	const char *why; /* protected, pidns, reused, cgroup, or NULL */
	/* What a dry-run or a real freeze names: "pid:N" and maybe "cgroup:PATH". */
	char target[320];
};

/* 1 if NStgid has a single id (this process is in the init pid namespace). */
int freeze_in_init_pidns(void);

/* Parse one NStgid line. Exposed for tests. */
int freeze_nstgid_line_is_init(const char *line);

/* Record pid 1, skip_tgid, and the parent chain. */
void freeze_arm(struct freeze_opts *opts);

/* /proc/<tgid>/stat field 22 (starttime ticks). 0 if unreadable. */
__u64 freeze_start_ticks(__u32 tgid);

/* /proc/<tgid>/stat fields 4 (ppid) and 5 (pgrp). 0 on failure. */
int freeze_ppid_pgrp(__u32 tgid, __u32 *ppid, __u32 *pgrp);

/* 1 if comm is sshd, systemd*, or a display server. */
int freeze_comm_protected(const char *comm);

/* Returns 0. Fills *out. Does not signal skip_tgid, protected tasks, or a
 * tgid whose starttime changed (expect_start 0 reads it around the pidfd).
 */
int freeze_tgid(const struct freeze_opts *opts, __u32 tgid, const char *comm,
		__u64 expect_start, struct freeze_result *out);

/* 0 and fills the absolute cgroup dir, or -EPERM when the path is refused. */
int freeze_cgroup_plan(const char *rel, char *full, size_t full_sz);

/* 1 if a cgroup.procs blob lists tgid as a whole token. */
int freeze_procs_contains(const char *text, unsigned tgid);

/* Where crash recovery records container cgroups this process froze.
 * NULL restores /run/entropy-guard.frozen. */
void freeze_set_state_path(const char *path);

/* Write 0 to each recorded container cgroup.freeze and remove the file. */
void freeze_thaw_recorded(void);

/* SIGCONT via pidfd after a starttime check, and thaw a container cgroup. */
int thaw_tgid(__u32 tgid, __u64 expect_start);

/* Resume every tgid this process actually stopped. */
void freeze_thaw_all(void);

/* Drop tracking for a tgid that exited. Does not signal a reused pid. */
void freeze_forget(__u32 tgid);

#endif /* ENTROPY_GUARD_FREEZE_H */
