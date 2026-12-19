/* SPDX-License-Identifier: Dual BSD/GPL
 *
 * Userspace process identity cache.
 *
 * Copyright (c) 2026. All rights reserved. Personal project; not open source.
 */

#define _GNU_SOURCE

#include <ctype.h>
#include <dirent.h>
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include <bpf/bpf.h>

#include "proc_cache.h"

static void copy_str(char *dst, size_t dst_sz, const char *src)
{
	size_t i;

	if (!dst || dst_sz == 0)
		return;
	dst[0] = '\0';
	if (!src)
		return;
	for (i = 0; i + 1 < dst_sz && src[i]; i++)
		dst[i] = src[i];
	dst[i] = '\0';
}

static void recount(struct proc_cache *c)
{
	unsigned i, live = 0, tomb = 0;

	if (!c)
		return;
	for (i = 0; i < PROC_CACHE_SLOTS; i++) {
		if (!c->slots[i].tgid)
			continue;
		if (c->slots[i].exited)
			tomb++;
		else
			live++;
	}
	c->nlive = live;
	c->ntomb = tomb;
}

void proc_cache_init(struct proc_cache *c)
{
	if (!c)
		return;
	memset(c, 0, sizeof(*c));
	c->map_fd = -1;
	c->map_fd2 = -1;
	c->proc_fs_ok = 1;
}

void proc_cache_bind_map(struct proc_cache *c, int map_fd)
{
	if (c)
		c->map_fd = map_fd;
}

void proc_cache_bind_map2(struct proc_cache *c, int map_fd)
{
	if (c)
		c->map_fd2 = map_fd;
}

void proc_cache_set_proc_fs(struct proc_cache *c, int ok)
{
	if (c)
		c->proc_fs_ok = ok ? 1 : 0;
}

static struct eg_proc_ident *slot_of(struct proc_cache *c, __u32 tgid)
{
	unsigned i;

	if (!c || tgid == 0)
		return NULL;
	for (i = 0; i < PROC_CACHE_SLOTS; i++) {
		if (c->slots[i].tgid == tgid)
			return &c->slots[i];
	}
	return NULL;
}

static struct eg_proc_ident *slot_alloc(struct proc_cache *c, __u32 tgid)
{
	unsigned i, victim = 0;
	__u64 oldest = ~0ULL;
	int have_victim = 0;

	for (i = 0; i < PROC_CACHE_SLOTS; i++) {
		if (c->slots[i].tgid == 0) {
			memset(&c->slots[i], 0, sizeof(c->slots[i]));
			c->slots[i].tgid = tgid;
			return &c->slots[i];
		}
	}
	/* Prefer an exited tombstone, then the oldest seen_ns. */
	for (i = 0; i < PROC_CACHE_SLOTS; i++) {
		if (c->slots[i].exited) {
			if (!have_victim || c->slots[i].seen_ns < oldest) {
				oldest = c->slots[i].seen_ns;
				victim = i;
				have_victim = 1;
			}
		}
	}
	if (!have_victim) {
		oldest = c->slots[0].seen_ns;
		victim = 0;
		for (i = 1; i < PROC_CACHE_SLOTS; i++) {
			if (c->slots[i].seen_ns < oldest) {
				oldest = c->slots[i].seen_ns;
				victim = i;
			}
		}
	}
	memset(&c->slots[victim], 0, sizeof(c->slots[victim]));
	c->slots[victim].tgid = tgid;
	return &c->slots[victim];
}

struct eg_proc_ident *proc_cache_put(struct proc_cache *c,
				     const struct eg_proc_ident *id)
{
	struct eg_proc_ident *s;

	if (!c || !id || id->tgid == 0)
		return NULL;
	s = slot_of(c, id->tgid);
	if (!s)
		s = slot_alloc(c, id->tgid);
	if (!s)
		return NULL;
	*s = *id;
	s->tgid = id->tgid;
	recount(c);
	return s;
}

const struct eg_proc_ident *proc_cache_get(const struct proc_cache *c, __u32 tgid)
{
	unsigned i;

	if (!c || tgid == 0)
		return NULL;
	for (i = 0; i < PROC_CACHE_SLOTS; i++) {
		if (c->slots[i].tgid == tgid)
			return &c->slots[i];
	}
	return NULL;
}

static int parse_stat_ids(const char *buf, __u32 *ppid)
{
	const char *rp;

	if (!buf)
		return -1;
	rp = strrchr(buf, ')');
	if (!rp || !rp[1])
		return -1;
	rp++;
	while (*rp == ' ')
		rp++;
	while (*rp && *rp != ' ')
		rp++;
	while (*rp == ' ')
		rp++;
	if (ppid)
		*ppid = (__u32)strtoul(rp, NULL, 10);
	return 0;
}

int proc_cache_read_proc(__u32 tgid, struct eg_proc_ident *out)
{
	char path[64];
	char buf[512];
	FILE *fp;
	ssize_t n;
	__u32 ppid = 0;

	if (!out || tgid == 0)
		return -EINVAL;
	memset(out, 0, sizeof(*out));
	out->tgid = tgid;

	snprintf(path, sizeof(path), "/proc/%u/stat", tgid);
	fp = fopen(path, "r");
	if (!fp)
		return -errno;
	if (!fgets(buf, sizeof(buf), fp)) {
		fclose(fp);
		return -EIO;
	}
	fclose(fp);
	if (parse_stat_ids(buf, &ppid) == 0)
		out->ppid = ppid;

	snprintf(path, sizeof(path), "/proc/%u/comm", tgid);
	fp = fopen(path, "r");
	if (fp) {
		if (fgets(buf, sizeof(buf), fp)) {
			size_t L = strlen(buf);

			if (L && buf[L - 1] == '\n')
				buf[L - 1] = '\0';
			copy_str(out->comm, sizeof(out->comm), buf);
		}
		fclose(fp);
	}

	snprintf(path, sizeof(path), "/proc/%u/exe", tgid);
	n = readlink(path, buf, sizeof(buf) - 1);
	if (n > 0) {
		buf[n] = '\0';
		if (n > 10 && strcmp(buf + n - 10, " (deleted)") == 0)
			buf[n - 10] = '\0';
		copy_str(out->exe, sizeof(out->exe), buf);
	}
	return 0;
}

static int bpf_lookup_fd(int fd, __u32 tgid, struct eg_proc_ident *out)
{
	if (fd < 0 || !out || tgid == 0)
		return -ENOENT;
	if (bpf_map_lookup_elem(fd, &tgid, out) != 0)
		return -errno;
	if (out->tgid == 0)
		out->tgid = tgid;
	return 0;
}

static int bpf_lookup(struct proc_cache *c, __u32 tgid, struct eg_proc_ident *out)
{
	struct eg_proc_ident alt;
	int err;

	if (!c || !out)
		return -ENOENT;
	err = bpf_lookup_fd(c->map_fd, tgid, out);
	if (bpf_lookup_fd(c->map_fd2, tgid, &alt) == 0) {
		/* Split maps: a live LSM fill beats an entropy tombstone. */
		if (err != 0 || (out->exited && !alt.exited) ||
		    (out->start_ns && alt.start_ns &&
		     alt.start_ns != out->start_ns && !alt.exited)) {
			*out = alt;
			return 0;
		}
		if (out->exe[0] == '/')
			return 0;
		if (!out->exe[0] && alt.exe[0])
			memcpy(out->exe, alt.exe, sizeof(out->exe));
		if (!out->ppid)
			out->ppid = alt.ppid;
		if (!out->comm[0] && alt.comm[0])
			memcpy(out->comm, alt.comm, sizeof(out->comm));
		if (!out->start_ns)
			out->start_ns = alt.start_ns;
		return 0;
	}
	if (err == 0 && out->exe[0] == '/')
		return 0;
	return err;
}

static int maps_bound(const struct proc_cache *c)
{
	return c && (c->map_fd >= 0 || c->map_fd2 >= 0);
}

static int same_task(const struct eg_proc_ident *a, const struct eg_proc_ident *b)
{
	if (!a || !b)
		return 0;
	if (a->start_ns && b->start_ns && a->start_ns != b->start_ns)
		return 0;
	return 1;
}

static void fill_missing(struct eg_proc_ident *dst, const struct eg_proc_ident *src)
{
	if (!dst || !src)
		return;
	if (!dst->ppid)
		dst->ppid = src->ppid;
	if (!dst->exe[0] && src->exe[0])
		copy_str(dst->exe, sizeof(dst->exe), src->exe);
	if (!dst->comm[0] && src->comm[0])
		copy_str(dst->comm, sizeof(dst->comm), src->comm);
	if (!dst->start_ns)
		dst->start_ns = src->start_ns;
	if (!dst->uid)
		dst->uid = src->uid;
}

static void fill_from_proc(struct proc_cache *c, __u32 tgid,
			   struct eg_proc_ident *id)
{
	struct eg_proc_ident live;

	if (!c || !id || !c->proc_fs_ok || id->exited)
		return;
	if (id->exe[0] == '/')
		return;
	if (proc_cache_read_proc(tgid, &live) != 0)
		return;
	if (live.exe[0])
		copy_str(id->exe, sizeof(id->exe), live.exe);
	if (!id->ppid)
		id->ppid = live.ppid;
	if (!id->comm[0] && live.comm[0])
		copy_str(id->comm, sizeof(id->comm), live.comm);
}

const struct eg_proc_ident *proc_cache_resolve(struct proc_cache *c, __u32 tgid)
{
	struct eg_proc_ident tmp;
	const struct eg_proc_ident *hit;

	if (!c || tgid == 0)
		return NULL;
	hit = proc_cache_get(c, tgid);

	if (maps_bound(c) && bpf_lookup(c, tgid, &tmp) == 0) {
		if (hit && same_task(hit, &tmp) && !tmp.from_exec &&
		    tmp.exe[0] != '/' && hit->exe[0] == '/')
			copy_str(tmp.exe, sizeof(tmp.exe), hit->exe);
		if (hit && same_task(hit, &tmp))
			fill_missing(&tmp, hit);
		fill_from_proc(c, tgid, &tmp);
		return proc_cache_put(c, &tmp);
	}

	if (!maps_bound(c) && hit && hit->exe[0] == '/')
		return hit;

	if (hit && hit->exited)
		return hit;

	if (c->proc_fs_ok && hit && !hit->exited && hit->exe[0] != '/' &&
	    proc_cache_read_proc(tgid, &tmp) == 0) {
		fill_missing(&tmp, hit);
		return proc_cache_put(c, &tmp);
	}

	if (hit && maps_bound(c) && c->proc_fs_ok && !hit->exited &&
	    proc_cache_read_proc(tgid, &tmp) == 0) {
		if (hit->start_ns)
			tmp.start_ns = hit->start_ns;
		tmp.from_exec = hit->from_exec;
		return proc_cache_put(c, &tmp);
	}

	if (hit)
		return hit;

	if (c->proc_fs_ok && proc_cache_read_proc(tgid, &tmp) == 0)
		return proc_cache_put(c, &tmp);
	return NULL;
}

unsigned proc_cache_seed_proc(struct proc_cache *c)
{
	DIR *d;
	struct dirent *de;
	unsigned n = 0;

	if (!c || !c->proc_fs_ok)
		return 0;
	d = opendir("/proc");
	if (!d)
		return 0;
	while ((de = readdir(d)) != NULL) {
		struct eg_proc_ident id;
		char *end = NULL;
		unsigned long v;
		unsigned i;

		if (!isdigit((unsigned char)de->d_name[0]))
			continue;
		v = strtoul(de->d_name, &end, 10);
		if (!end || *end || v == 0 || v > 0xffffffffUL)
			continue;
		if (proc_cache_read_proc((__u32)v, &id) != 0)
			continue;
		/* Keep a BPF exec record if one is already present. */
		for (i = 0; i < PROC_CACHE_SLOTS; i++) {
			if (c->slots[i].tgid == id.tgid && c->slots[i].from_exec)
				goto next;
		}
		if (proc_cache_put(c, &id))
			n++;
	next:
		;
	}
	closedir(d);
	return n;
}

void proc_cache_note_exit(struct proc_cache *c, __u32 tgid)
{
	struct eg_proc_ident *s;
	struct eg_proc_ident tmp;

	if (!c || tgid == 0)
		return;
	if (bpf_lookup(c, tgid, &tmp) == 0) {
		tmp.exited = 1;
		proc_cache_put(c, &tmp);
		return;
	}
	s = slot_of(c, tgid);
	if (s) {
		s->exited = 1;
		recount(c);
	}
}

unsigned proc_cache_count(const struct proc_cache *c)
{
	unsigned i, n = 0;

	if (!c)
		return 0;
	for (i = 0; i < PROC_CACHE_SLOTS; i++) {
		if (c->slots[i].tgid)
			n++;
	}
	return n;
}

void proc_cache_exe(const struct proc_cache *c, __u32 tgid, char *dst,
		    size_t dst_sz)
{
	const struct eg_proc_ident *id;

	if (!dst || dst_sz == 0)
		return;
	dst[0] = '\0';
	id = proc_cache_get(c, tgid);
	if (id && id->exe[0])
		copy_str(dst, dst_sz, id->exe);
}

__u32 proc_cache_ppid(const struct proc_cache *c, __u32 tgid)
{
	const struct eg_proc_ident *id = proc_cache_get(c, tgid);

	return id ? id->ppid : 0;
}
