/* SPDX-License-Identifier: Dual BSD/GPL
 *
 * SIGSTOP + optional cgroup v2 freeze. Best-effort; no extra libraries.
 *
 * Copyright (c) 2026. All rights reserved. Personal project; not open source.
 */

#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <stdio.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#include "freeze.h"

#define CGROUP_ROOT "/sys/fs/cgroup"
#define CGROUP_PARENT CGROUP_ROOT "/entropy-guard-freeze"

static int write_str(const char *path, const char *s)
{
	int fd = open(path, O_WRONLY | O_CLOEXEC);
	ssize_t n, want;

	if (fd < 0)
		return -errno;
	want = (ssize_t)strlen(s);
	n = write(fd, s, (size_t)want);
	close(fd);
	if (n != want)
		return n < 0 ? -errno : -EIO;
	return 0;
}

static int cgroup_v2_unified(void)
{
	return access(CGROUP_ROOT "/cgroup.controllers", F_OK) == 0;
}

static int try_cgroup_freeze(__u32 tgid)
{
	char dir[160], procs[180], fr[180], pidbuf[32];
	int err;

	if (!cgroup_v2_unified())
		return -ENOTSUP;
	if (mkdir(CGROUP_PARENT, 0755) && errno != EEXIST)
		return -errno;
	snprintf(dir, sizeof(dir), "%s/%u", CGROUP_PARENT, tgid);
	if (mkdir(dir, 0755) && errno != EEXIST)
		return -errno;
	snprintf(procs, sizeof(procs), "%s/cgroup.procs", dir);
	snprintf(pidbuf, sizeof(pidbuf), "%u\n", tgid);
	err = write_str(procs, pidbuf);
	if (err)
		return err;
	snprintf(fr, sizeof(fr), "%s/cgroup.freeze", dir);
	return write_str(fr, "1\n");
}

int freeze_tgid(const struct freeze_opts *opts, __u32 tgid, const char *comm,
		struct freeze_result *out)
{
	struct freeze_result local;

	if (!out)
		out = &local;
	memset(out, 0, sizeof(*out));
	if (!opts || tgid == 0)
		return -EINVAL;
	if (tgid == opts->skip_tgid ||
	    (comm && strncmp(comm, "entropy-guard", 16) == 0)) {
		out->skipped_self = true;
		return 0;
	}

	if (!opts->enable) {
		out->dry_run = true;
		return 0;
	}

	if (kill((pid_t)tgid, SIGSTOP) != 0)
		out->sigstop_err = -errno;

	if (opts->cgroup) {
		out->cgroup_err = try_cgroup_freeze(tgid);
	} else {
		out->cgroup_err = -ENOTSUP;
	}
	return 0;
}
