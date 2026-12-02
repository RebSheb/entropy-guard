/* SPDX-License-Identifier: Dual BSD/GPL
 *
 * pidfd SIGSTOP plus optional cgroup v2 freeze. Best-effort; no extra
 * libraries. A comm match is not used to skip the daemon itself.
 *
 * Copyright (c) 2026. All rights reserved. Personal project; not open source.
 */

#define _GNU_SOURCE

#include <ctype.h>
#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <unistd.h>

#include "freeze.h"

#define CGROUP_ROOT "/sys/fs/cgroup"
#define CGROUP_PARENT CGROUP_ROOT "/entropy-guard-freeze"

struct frozen_slot {
	__u32 tgid;
	__u64 start_ticks;
	int cgroup;
	int used;
};

static struct frozen_slot frozen_tab[FREEZE_TRACK_MAX];

#ifndef __NR_pidfd_open
#define __NR_pidfd_open 434
#endif
#ifndef __NR_pidfd_send_signal
#define __NR_pidfd_send_signal 424
#endif

static int pidfd_open_tgid(__u32 tgid)
{
	return (int)syscall(__NR_pidfd_open, (pid_t)tgid, 0);
}

static int pidfd_send(__u32 fd, int sig)
{
	return (int)syscall(__NR_pidfd_send_signal, fd, sig, NULL, 0);
}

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

static int try_cgroup_freeze(__u32 tgid, int freeze_on)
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
	if (freeze_on) {
		snprintf(procs, sizeof(procs), "%s/cgroup.procs", dir);
		snprintf(pidbuf, sizeof(pidbuf), "%u\n", tgid);
		err = write_str(procs, pidbuf);
		if (err)
			return err;
	}
	snprintf(fr, sizeof(fr), "%s/cgroup.freeze", dir);
	err = write_str(fr, freeze_on ? "1\n" : "0\n");
	if (!freeze_on)
		rmdir(dir);
	return err;
}

int freeze_nstgid_line_is_init(const char *line)
{
	const char *p;
	int ids = 0;

	if (!line)
		return 0;
	p = line;
	if (strncmp(p, "NStgid:", 7) == 0)
		p += 7;
	while (*p) {
		if (*p >= '0' && *p <= '9') {
			ids++;
			while (*p >= '0' && *p <= '9')
				p++;
		} else {
			p++;
		}
	}
	return ids == 1;
}

int freeze_in_init_pidns(void)
{
	FILE *fp;
	char line[256];
	int ok = 0;

	fp = fopen("/proc/self/status", "r");
	if (!fp)
		return 0;
	while (fgets(line, sizeof(line), fp)) {
		if (strncmp(line, "NStgid:", 7) == 0) {
			ok = freeze_nstgid_line_is_init(line);
			break;
		}
	}
	fclose(fp);
	return ok;
}

static void protect_add(struct freeze_opts *opts, __u32 pid)
{
	int i;

	if (!opts || pid == 0 || opts->nprotected >= FREEZE_PROTECT_MAX)
		return;
	for (i = 0; i < opts->nprotected; i++) {
		if (opts->protected[i] == pid)
			return;
	}
	opts->protected[opts->nprotected++] = pid;
}

static __u32 ppid_of(__u32 pid)
{
	char path[64], buf[256];
	FILE *fp;
	__u32 ppid = 0;

	snprintf(path, sizeof(path), "/proc/%u/status", pid);
	fp = fopen(path, "r");
	if (!fp)
		return 0;
	while (fgets(buf, sizeof(buf), fp)) {
		if (sscanf(buf, "PPid: %u", &ppid) == 1)
			break;
	}
	fclose(fp);
	return ppid;
}

void freeze_arm(struct freeze_opts *opts)
{
	__u32 pid;
	int i;

	if (!opts)
		return;
	opts->nprotected = 0;
	protect_add(opts, 1);
	if (opts->skip_tgid)
		protect_add(opts, opts->skip_tgid);
	pid = opts->skip_tgid ? opts->skip_tgid : (__u32)getpid();
	for (i = 0; i < 16 && pid > 1; i++) {
		pid = ppid_of(pid);
		if (pid == 0)
			break;
		protect_add(opts, pid);
	}
	opts->init_pidns = freeze_in_init_pidns();
}

__u64 freeze_start_ticks(__u32 tgid)
{
	char path[64];
	char buf[512];
	FILE *fp;
	char *rp;
	unsigned long long ticks = 0;
	int field;

	if (tgid == 0)
		return 0;
	snprintf(path, sizeof(path), "/proc/%u/stat", tgid);
	fp = fopen(path, "r");
	if (!fp)
		return 0;
	if (!fgets(buf, sizeof(buf), fp)) {
		fclose(fp);
		return 0;
	}
	fclose(fp);
	rp = strrchr(buf, ')');
	if (!rp || !rp[1])
		return 0;
	/* Field 3 is the first token after ')'. starttime is field 22. */
	rp++;
	for (field = 3; field < 22; field++) {
		while (*rp == ' ')
			rp++;
		if (*rp == '\0')
			return 0;
		while (*rp && *rp != ' ')
			rp++;
	}
	while (*rp == ' ')
		rp++;
	ticks = strtoull(rp, NULL, 10);
	return (__u64)ticks;
}

int freeze_comm_protected(const char *comm)
{
	static const char *exact[] = {
		"sshd",	       "Xorg",		"Xwayland", "gnome-shell",
		"kwin_wayland", "kwin_x11",	"sway",	    "weston",
		"mutter",      "wayfire",	"hyprland", "labwc",
		"cosmic-comp", "plasmashell",	"X",	    NULL
	};
	int i;

	if (!comm || !comm[0])
		return 0;
	if (strncmp(comm, "systemd", 7) == 0)
		return 1;
	for (i = 0; exact[i]; i++) {
		if (strncmp(comm, exact[i], 16) == 0)
			return 1;
	}
	return 0;
}

static int pid_protected(const struct freeze_opts *opts, __u32 tgid)
{
	int i;

	if (tgid == 1)
		return 1;
	if (!opts)
		return 0;
	for (i = 0; i < opts->nprotected; i++) {
		if (opts->protected[i] == tgid)
			return 1;
	}
	return 0;
}

static void read_comm(__u32 tgid, char *out, size_t out_sz)
{
	char path[64];
	FILE *fp;
	size_t n;

	if (!out || out_sz == 0)
		return;
	out[0] = '\0';
	snprintf(path, sizeof(path), "/proc/%u/comm", tgid);
	fp = fopen(path, "r");
	if (!fp)
		return;
	if (fgets(out, (int)out_sz, fp)) {
		n = strlen(out);
		if (n && out[n - 1] == '\n')
			out[n - 1] = '\0';
	}
	fclose(fp);
}

static void track_frozen(__u32 tgid, __u64 start, int cgroup)
{
	int i, free_i = -1;

	for (i = 0; i < FREEZE_TRACK_MAX; i++) {
		if (frozen_tab[i].used && frozen_tab[i].tgid == tgid) {
			frozen_tab[i].start_ticks = start;
			frozen_tab[i].cgroup = cgroup;
			return;
		}
		if (!frozen_tab[i].used && free_i < 0)
			free_i = i;
	}
	if (free_i < 0)
		free_i = 0;
	frozen_tab[free_i].used = 1;
	frozen_tab[free_i].tgid = tgid;
	frozen_tab[free_i].start_ticks = start;
	frozen_tab[free_i].cgroup = cgroup;
}

void freeze_forget(__u32 tgid)
{
	int i;

	for (i = 0; i < FREEZE_TRACK_MAX; i++) {
		if (frozen_tab[i].used && frozen_tab[i].tgid == tgid)
			frozen_tab[i].used = 0;
	}
}

int thaw_tgid(__u32 tgid, __u64 expect_start)
{
	__u64 now;
	int fd, err = 0;

	if (tgid == 0 || tgid == 1)
		return -EPERM;
	now = freeze_start_ticks(tgid);
	if (expect_start && now && now != expect_start)
		return -ESRCH;
	if (!now)
		return -ESRCH;
	fd = pidfd_open_tgid(tgid);
	if (fd < 0)
		return -errno;
	if (freeze_start_ticks(tgid) != now) {
		close(fd);
		return -ESRCH;
	}
	if (pidfd_send(fd, SIGCONT) != 0)
		err = -errno;
	close(fd);
	(void)try_cgroup_freeze(tgid, 0);
	freeze_forget(tgid);
	return err;
}

void freeze_thaw_all(void)
{
	int i;

	for (i = 0; i < FREEZE_TRACK_MAX; i++) {
		if (!frozen_tab[i].used)
			continue;
		(void)thaw_tgid(frozen_tab[i].tgid, frozen_tab[i].start_ticks);
		frozen_tab[i].used = 0;
	}
}

int freeze_tgid(const struct freeze_opts *opts, __u32 tgid, const char *comm,
		__u64 expect_start, struct freeze_result *out)
{
	struct freeze_result local;
	char commbuf[32];
	const char *use = comm;
	__u64 start, again;
	int fd;

	if (!out)
		out = &local;
	memset(out, 0, sizeof(*out));
	if (!opts || tgid == 0)
		return -EINVAL;
	if (tgid == opts->skip_tgid) {
		out->skipped_self = true;
		out->why = "self";
		return 0;
	}
	if (!use || !use[0]) {
		read_comm(tgid, commbuf, sizeof(commbuf));
		use = commbuf;
	}
	if (pid_protected(opts, tgid) || freeze_comm_protected(use)) {
		out->refused = true;
		out->why = "protected";
		return 0;
	}
	if (opts->enable && !opts->init_pidns) {
		out->refused = true;
		out->why = "pidns";
		return 0;
	}
	if (!opts->enable) {
		out->dry_run = true;
		return 0;
	}

	start = freeze_start_ticks(tgid);
	if (expect_start && start && start != expect_start) {
		out->refused = true;
		out->why = "reused";
		return 0;
	}
	if (!start) {
		out->sigstop_err = -ESRCH;
		return 0;
	}
	fd = pidfd_open_tgid(tgid);
	if (fd < 0) {
		out->sigstop_err = -errno;
		return 0;
	}
	again = freeze_start_ticks(tgid);
	if (!again || again != start) {
		close(fd);
		out->refused = true;
		out->why = "reused";
		return 0;
	}
	if (pidfd_send(fd, SIGSTOP) != 0)
		out->sigstop_err = -errno;
	close(fd);

	if (opts->cgroup)
		out->cgroup_err = try_cgroup_freeze(tgid, 1);
	else
		out->cgroup_err = -ENOTSUP;
	if (out->sigstop_err == 0)
		track_frozen(tgid, start, opts->cgroup && out->cgroup_err == 0);
	return 0;
}
