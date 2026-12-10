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

#include "cgroup_path.h"
#include "freeze.h"

#define CGROUP_ROOT "/sys/fs/cgroup"
#define FREEZE_STATE_DEFAULT "/run/entropy-guard.frozen"

static char freeze_state_path[256] = FREEZE_STATE_DEFAULT;

static int freeze_cgroup_set(const char *full, int freeze_on);

struct frozen_slot {
	__u32 tgid;
	__u64 start_ticks;
	int cgroup;
	int used;
	char cgroup_path[320];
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

int freeze_cgroup_plan(const char *rel, char *full, size_t full_sz)
{
	struct eg_cg_info info;
	const char *body;

	if (!full || full_sz < 2)
		return -EINVAL;
	full[0] = '\0';
	if (eg_cgroup_parse(rel, &info) != 0 || !info.container)
		return -EPERM;
	body = eg_cgroup_body(info.path);
	while (*body == '/')
		body++;
	if (!body[0])
		return -EPERM;
	if (strncmp(info.path, CGROUP_ROOT "/", strlen(CGROUP_ROOT) + 1) == 0 ||
	    strcmp(info.path, CGROUP_ROOT) == 0)
		snprintf(full, full_sz, "%s", info.path);
	else
		snprintf(full, full_sz, "%s/%s", CGROUP_ROOT, body);
	return 0;
}

int freeze_procs_contains(const char *text, unsigned tgid)
{
	const char *p;

	if (!text)
		return 0;
	p = text;
	while (*p) {
		char *end = NULL;
		unsigned long v;

		while (*p == ' ' || *p == '\t' || *p == '\n' || *p == '\r')
			p++;
		if (!*p)
			break;
		v = strtoul(p, &end, 10);
		if (end == p) {
			while (*p && *p != '\n')
				p++;
			continue;
		}
		if (v == (unsigned long)tgid)
			return 1;
		p = end;
	}
	return 0;
}

static int freeze_cgroup_has_tgid(const char *full, unsigned tgid)
{
	char path[400];
	FILE *fp;
	char line[64];
	int found = 0;

	if (!full || !full[0] || tgid == 0)
		return -EINVAL;
	snprintf(path, sizeof(path), "%s/cgroup.procs", full);
	fp = fopen(path, "re");
	if (!fp)
		return -errno;
	while (fgets(line, sizeof(line), fp)) {
		if (freeze_procs_contains(line, tgid)) {
			found = 1;
			break;
		}
	}
	fclose(fp);
	return found;
}

void freeze_set_state_path(const char *path)
{
	if (!path || !path[0])
		snprintf(freeze_state_path, sizeof(freeze_state_path), "%s",
			 FREEZE_STATE_DEFAULT);
	else
		snprintf(freeze_state_path, sizeof(freeze_state_path), "%s", path);
}

static void freeze_state_add(const char *full)
{
	FILE *fp;

	if (!full || !full[0] || !freeze_state_path[0])
		return;
	fp = fopen(freeze_state_path, "a");
	if (!fp)
		return;
	fprintf(fp, "%s\n", full);
	fclose(fp);
}

static void freeze_state_del(const char *full)
{
	FILE *fp, *out;
	char line[400];
	char tmp[280];

	if (!full || !full[0] || !freeze_state_path[0])
		return;
	fp = fopen(freeze_state_path, "re");
	if (!fp)
		return;
	snprintf(tmp, sizeof(tmp), "%s.tmp", freeze_state_path);
	out = fopen(tmp, "we");
	if (!out) {
		fclose(fp);
		return;
	}
	while (fgets(line, sizeof(line), fp)) {
		size_t n = strlen(line);

		if (n && line[n - 1] == '\n')
			line[--n] = '\0';
		if (strcmp(line, full) == 0)
			continue;
		fprintf(out, "%s\n", line);
	}
	fclose(fp);
	fclose(out);
	if (rename(tmp, freeze_state_path) != 0)
		unlink(tmp);
}

void freeze_thaw_recorded(void)
{
	FILE *fp;
	char line[400];

	if (!freeze_state_path[0])
		return;
	fp = fopen(freeze_state_path, "re");
	if (!fp)
		return;
	while (fgets(line, sizeof(line), fp)) {
		char full[300];
		size_t n = strlen(line);

		if (n && line[n - 1] == '\n')
			line[--n] = '\0';
		if (!line[0])
			continue;
		if (freeze_cgroup_plan(line, full, sizeof(full)) != 0)
			continue;
		(void)freeze_cgroup_set(full, 0);
	}
	fclose(fp);
	unlink(freeze_state_path);
}

/* Write cgroup.freeze on a container scope. Does not create or move cgroups. */
static int freeze_cgroup_set(const char *full, int freeze_on)
{
	char fr[400];

	if (!full || !full[0])
		return -EINVAL;
	if (!cgroup_v2_unified())
		return -ENOTSUP;
	snprintf(fr, sizeof(fr), "%s/cgroup.freeze", full);
	return write_str(fr, freeze_on ? "1\n" : "0\n");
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

int freeze_ppid_pgrp(__u32 tgid, __u32 *ppid, __u32 *pgrp)
{
	char path[64];
	char buf[512];
	FILE *fp;
	char *rp;
	unsigned long pp = 0, pg = 0;

	if (ppid)
		*ppid = 0;
	if (pgrp)
		*pgrp = 0;
	if (tgid == 0)
		return -EINVAL;
	snprintf(path, sizeof(path), "/proc/%u/stat", tgid);
	fp = fopen(path, "r");
	if (!fp)
		return -errno;
	if (!fgets(buf, sizeof(buf), fp)) {
		fclose(fp);
		return -EIO;
	}
	fclose(fp);
	rp = strrchr(buf, ')');
	if (!rp || !rp[1])
		return -EINVAL;
	rp++;
	while (*rp == ' ')
		rp++;
	while (*rp && *rp != ' ')
		rp++;
	while (*rp == ' ')
		rp++;
	pp = strtoul(rp, &rp, 10);
	while (*rp == ' ')
		rp++;
	pg = strtoul(rp, NULL, 10);
	if (ppid)
		*ppid = (__u32)pp;
	if (pgrp)
		*pgrp = (__u32)pg;
	return 0;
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

static void track_frozen(__u32 tgid, __u64 start, int cgroup, const char *full)
{
	int i, free_i = -1;

	for (i = 0; i < FREEZE_TRACK_MAX; i++) {
		if (frozen_tab[i].used && frozen_tab[i].tgid == tgid) {
			frozen_tab[i].start_ticks = start;
			frozen_tab[i].cgroup = cgroup;
			if (full)
				snprintf(frozen_tab[i].cgroup_path,
					 sizeof(frozen_tab[i].cgroup_path), "%s", full);
			return;
		}
		if (!frozen_tab[i].used && free_i < 0)
			free_i = i;
	}
	if (free_i < 0)
		free_i = 0;
	memset(&frozen_tab[free_i], 0, sizeof(frozen_tab[free_i]));
	frozen_tab[free_i].used = 1;
	frozen_tab[free_i].tgid = tgid;
	frozen_tab[free_i].start_ticks = start;
	frozen_tab[free_i].cgroup = cgroup;
	if (full)
		snprintf(frozen_tab[free_i].cgroup_path,
			 sizeof(frozen_tab[free_i].cgroup_path), "%s", full);
}

void freeze_forget(__u32 tgid)
{
	int i;

	for (i = 0; i < FREEZE_TRACK_MAX; i++) {
		if (!frozen_tab[i].used || frozen_tab[i].tgid != tgid)
			continue;
		if (frozen_tab[i].cgroup_path[0]) {
			(void)freeze_cgroup_set(frozen_tab[i].cgroup_path, 0);
			freeze_state_del(frozen_tab[i].cgroup_path);
		}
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
	{
		int i;

		for (i = 0; i < FREEZE_TRACK_MAX; i++) {
			if (frozen_tab[i].used && frozen_tab[i].tgid == tgid &&
			    frozen_tab[i].cgroup_path[0]) {
				(void)freeze_cgroup_set(frozen_tab[i].cgroup_path, 0);
				freeze_state_del(frozen_tab[i].cgroup_path);
				break;
			}
		}
	}
	freeze_forget(tgid);
	return err;
}

void freeze_thaw_all(void)
{
	int i;

	for (i = 0; i < FREEZE_TRACK_MAX; i++) {
		if (!frozen_tab[i].used)
			continue;
		if (frozen_tab[i].cgroup_path[0]) {
			(void)freeze_cgroup_set(frozen_tab[i].cgroup_path, 0);
			freeze_state_del(frozen_tab[i].cgroup_path);
			frozen_tab[i].cgroup_path[0] = '\0';
		}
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
	{
		char full[300];
		int plan = -ENOTSUP;

		snprintf(out->target, sizeof(out->target), "pid:%u", tgid);
		if (opts->cgroup && opts->cgroup_path[0]) {
			plan = freeze_cgroup_plan(opts->cgroup_path, full, sizeof(full));
			if (plan == 0)
				snprintf(out->target, sizeof(out->target),
					 "pid:%u cgroup:%s", tgid, full);
			else
				out->cgroup_err = plan;
		} else if (opts->cgroup) {
			out->cgroup_err = -ENOTSUP;
		}
		if (!opts->enable) {
			out->dry_run = true;
			return 0;
		}
		(void)plan;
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

	if (out->sigstop_err == 0) {
		char stored[300];
		const char *full = NULL;

		stored[0] = '\0';
		if (opts->cgroup && opts->cgroup_path[0] &&
		    freeze_cgroup_plan(opts->cgroup_path, stored, sizeof(stored)) == 0) {
			int mem = freeze_cgroup_has_tgid(stored, tgid);

			if (mem != 1) {
				out->cgroup_err = mem < 0 ? mem : -ENOENT;
			} else {
				freeze_state_add(stored);
				out->cgroup_err = freeze_cgroup_set(stored, 1);
				if (out->cgroup_err == 0)
					full = stored;
				else
					freeze_state_del(stored);
			}
		}
		track_frozen(tgid, start, full != NULL, full);
	}
	return 0;
}
