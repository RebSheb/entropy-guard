/* SPDX-License-Identifier: Dual BSD/GPL
 *
 * Build a scope_set from flags, a config buffer, or the workstation preset.
 * Userspace only.
 *
 * Copyright (c) 2026. All rights reserved. Personal project; not open source.
 */

#ifndef ENTROPY_GUARD_SCOPE_PARSE_H
#define ENTROPY_GUARD_SCOPE_PARSE_H

#include <ctype.h>
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>

#include "magic.h"
#include "scope.h"

struct scope_set {
	struct eg_scope_cfg cfg;
	struct eg_path_rule paths[EG_SCOPE_RULES];
	struct eg_proc_rule procs[EG_PROC_RULES];
	struct eg_ino_rule inos[EG_INO_RULES];
	char deep_path[EG_DEEP_PATHS][EG_DEEP_PATH_LEN];
	unsigned char deep_kind[EG_DEEP_PATHS];
	unsigned ndeep;
};

static inline void scope_set_init(struct scope_set *s)
{
	if (!s)
		return;
	memset(s, 0, sizeof(*s));
	s->cfg.magic_high_mbit = EG_MAGIC_HIGH_MBIT;
}

static inline void scope_set_refresh(struct scope_set *s)
{
	__u32 i;

	if (!s)
		return;
	s->cfg.npath = 0;
	s->cfg.nwatch = 0;
	s->cfg.nproc = 0;
	s->cfg.path_filter = 0;
	s->cfg.check_exe = 0;
	s->cfg.check_cgroup = 0;
	s->cfg.ino_filter = 0;
	s->cfg.nino = 0;
	s->cfg.nwatch_ino = 0;
	for (i = 0; i < EG_SCOPE_RULES; i++) {
		if (s->paths[i].kind == EG_PATH_NONE || s->paths[i].ncomp == 0)
			break;
		s->cfg.npath++;
		s->cfg.path_filter = 1;
		if (s->paths[i].kind == EG_PATH_WATCH)
			s->cfg.nwatch++;
	}
	for (i = 0; i < EG_PROC_RULES; i++) {
		if (s->procs[i].kind == EG_PROC_TRACK)
			break;
		s->cfg.nproc++;
		if (s->procs[i].has_exe)
			s->cfg.check_exe = 1;
		if (s->procs[i].has_cgroup)
			s->cfg.check_cgroup = 1;
	}
}

/* Fill comp[] root-first. Rejects relative paths, "/", and deep components. */
static inline int eg_walk_from_path(const char *path, struct eg_walk *w)
{
	const char *p;

	if (!w)
		return -EINVAL;
	memset(w, 0, sizeof(*w));
	if (!path || path[0] != '/')
		return -EINVAL;
	p = path;
	while (*p) {
		const char *start;
		size_t len;

		while (*p == '/')
			p++;
		if (!*p)
			break;
		start = p;
		while (*p && *p != '/')
			p++;
		len = (size_t)(p - start);
		if (len == 0)
			continue;
		if (len > EG_SCOPE_COMP_MAX)
			return -ENAMETOOLONG;
		if (w->n >= EG_SCOPE_DEPTH)
			return -E2BIG;
		memcpy(w->comp[w->n], start, len);
		w->len[w->n] = (__u8)len;
		w->n++;
	}
	if (w->n == 0)
		return -EINVAL;
	w->from_root = 1;
	eg_walk_hash(w);
	return 0;
}

/* glibc st_dev -> kernel sb->s_dev (12-bit major, 20-bit minor). */
static inline __u32 eg_kdev(unsigned long long dev)
{
	unsigned int maj = (unsigned int)((dev >> 8) & 0xfff);
	unsigned int min = (unsigned int)((dev & 0xff) | ((dev >> 12) & 0xfff00));

	return ((__u32)maj << 20) | (__u32)min;
}

/* Paths the 8-component string rule cannot hold. Bound by dev+inode later. */
static inline int scope_add_deep(struct scope_set *s, __u8 kind, const char *path)
{
	size_t n;

	if (!s || !path || path[0] != '/')
		return -EINVAL;
	if (kind != EG_PATH_WATCH && kind != EG_PATH_IGNORE && kind != EG_PATH_CANARY)
		return -EINVAL;
	n = strlen(path);
	if (n == 0 || n >= EG_DEEP_PATH_LEN)
		return -ENAMETOOLONG;
	if (s->ndeep >= EG_DEEP_PATHS)
		return -ENOSPC;
	memcpy(s->deep_path[s->ndeep], path, n + 1);
	s->deep_kind[s->ndeep] = kind;
	s->ndeep++;
	return 0;
}

static inline int scope_add_ino(struct scope_set *s, __u8 kind, __u32 dev, __u64 ino)
{
	__u32 i;

	if (!s || !dev || !ino)
		return -EINVAL;
	if (kind != EG_PATH_WATCH && kind != EG_PATH_IGNORE && kind != EG_PATH_CANARY)
		return -EINVAL;
	for (i = 0; i < s->cfg.nino && i < EG_INO_RULES; i++) {
		if (s->inos[i].key.dev == dev && s->inos[i].key.ino == ino) {
			if (kind == EG_PATH_CANARY)
				s->inos[i].kind = EG_PATH_CANARY;
			else if (kind == EG_PATH_IGNORE && s->inos[i].kind != EG_PATH_CANARY)
				s->inos[i].kind = EG_PATH_IGNORE;
			return 0;
		}
	}
	if (s->cfg.nino >= EG_INO_RULES)
		return -ENOSPC;
	memset(&s->inos[s->cfg.nino], 0, sizeof(s->inos[0]));
	s->inos[s->cfg.nino].key.dev = dev;
	s->inos[s->cfg.nino].key.ino = ino;
	s->inos[s->cfg.nino].kind = kind;
	s->cfg.nino++;
	s->cfg.ino_filter = 1;
	if (kind == EG_PATH_WATCH)
		s->cfg.nwatch_ino++;
	return 0;
}

static inline int scope_ino_keep(const struct scope_set *s, const struct eg_ino_key *anc,
				__u32 nanc, int reached_root)
{
	if (!s || !s->cfg.ino_filter)
		return 1;
	return eg_ino_keep(s->inos, s->cfg.nino, s->cfg.nwatch_ino, anc, nanc,
			   reached_root);
}

/* Mountinfo octal escapes (\040 space, \011 tab, \012 nl, \054 comma, \134 \\). */
static inline int eg_unescape_octal(const char *in, const char *end, char *out,
				   size_t out_sz)
{
	size_t o = 0;

	if (!out || out_sz == 0)
		return -1;
	out[0] = '\0';
	if (!in)
		return -1;
	if (!end)
		end = in + strlen(in);
	while (in < end && o + 1 < out_sz) {
		if (*in == '\\' && in + 3 < end &&
		    in[1] >= '0' && in[1] <= '7' &&
		    in[2] >= '0' && in[2] <= '7' &&
		    in[3] >= '0' && in[3] <= '7') {
			out[o++] = (char)(((in[1] - '0') << 6) | ((in[2] - '0') << 3) |
					  (in[3] - '0'));
			in += 4;
			continue;
		}
		out[o++] = *in++;
	}
	out[o] = '\0';
	return o ? 0 : -1;
}

/* Copy upperdir= from a mount option string. Returns 0 when present. */
static inline int eg_overlay_upperdir(const char *opts, char *out, size_t out_sz)
{
	const char *p, *end;

	if (!out || out_sz == 0)
		return -1;
	out[0] = '\0';
	if (!opts)
		return -1;
	p = strstr(opts, "upperdir=");
	if (!p)
		return -1;
	p += 9;
	end = p;
	while (*end) {
		if (*end == '\\' && end[1] && end[2] && end[3] &&
		    end[1] >= '0' && end[1] <= '7' &&
		    end[2] >= '0' && end[2] <= '7' &&
		    end[3] >= '0' && end[3] <= '7') {
			end += 4;
			continue;
		}
		if (*end == ',')
			break;
		end++;
	}
	return eg_unescape_octal(p, end, out, out_sz);
}

/*
 * Longest overlay mount covering path. mountinfo is the text of a mountinfo
 * file. Writes the host upper path (upperdir + path relative to the mount).
 */
static inline int eg_overlay_upper_for(const char *mountinfo, const char *path,
				      char *upper, size_t upper_sz)
{
	const char *line;
	size_t best = 0;
	char best_upper[EG_DEEP_PATH_LEN];
	char best_mnt[EG_DEEP_PATH_LEN];

	if (!upper || upper_sz == 0)
		return -1;
	upper[0] = '\0';
	best_upper[0] = '\0';
	best_mnt[0] = '\0';
	if (!mountinfo || !path || path[0] != '/')
		return -1;
	line = mountinfo;
	while (*line) {
		const char *nl = strchr(line, '\n');
		char row[1024];
		size_t len = nl ? (size_t)(nl - line) : strlen(line);
		char *save = NULL;
		char *tok, *mnt = NULL, *fstype = NULL, *opts = NULL;
		int field = 0;
		int after = 0;
		char up[EG_DEEP_PATH_LEN];

		if (len >= sizeof(row))
			len = sizeof(row) - 1;
		memcpy(row, line, len);
		row[len] = '\0';
		if (nl)
			line = nl + 1;
		else
			line += len;
		for (tok = strtok_r(row, " ", &save); tok;
		     tok = strtok_r(NULL, " ", &save)) {
			if (!after) {
				if (strcmp(tok, "-") == 0) {
					after = 1;
					field = 0;
					continue;
				}
				field++;
				if (field == 5)
					mnt = tok;
			} else {
				field++;
				if (field == 1)
					fstype = tok;
				else if (field == 3)
					opts = tok;
			}
		}
		if (!mnt || !fstype || strcmp(fstype, "overlay") != 0)
			continue;
		if (strncmp(path, mnt, strlen(mnt)) != 0)
			continue;
		if (path[strlen(mnt)] != '\0' && path[strlen(mnt)] != '/' &&
		    strcmp(mnt, "/") != 0)
			continue;
		if (eg_overlay_upperdir(opts, up, sizeof(up)) != 0)
			continue;
		if (strlen(mnt) >= best) {
			best = strlen(mnt);
			snprintf(best_mnt, sizeof(best_mnt), "%s", mnt);
			snprintf(best_upper, sizeof(best_upper), "%s", up);
		}
	}
	if (!best || !best_upper[0])
		return -1;
	if (strcmp(best_mnt, "/") == 0)
		snprintf(upper, upper_sz, "%s%s", best_upper, path);
	else if (strcmp(path, best_mnt) == 0)
		snprintf(upper, upper_sz, "%s", best_upper);
	else
		snprintf(upper, upper_sz, "%s%s", best_upper, path + strlen(best_mnt));
	return 0;
}

static inline int scope_stat_ino(const char *path, __u32 *dev, __u64 *ino)
{
	struct stat st;

	if (!path || !dev || !ino)
		return -EINVAL;
	if (stat(path, &st) != 0)
		return -errno;
	*dev = eg_kdev((unsigned long long)st.st_dev);
	*ino = (__u64)st.st_ino;
	return 0;
}

static inline int scope_rule_path(const struct eg_path_rule *r, char *out, size_t sz)
{
	size_t o = 0;
	__u8 i;

	if (!r || !out || sz == 0)
		return -EINVAL;
	out[0] = '\0';
	for (i = 0; i < r->ncomp && i < EG_SCOPE_DEPTH; i++) {
		if (o + 1 + r->len[i] >= sz)
			return -ENAMETOOLONG;
		out[o++] = '/';
		memcpy(out + o, r->comp[i], r->len[i]);
		o += r->len[i];
		out[o] = '\0';
	}
	return o ? 0 : -EINVAL;
}

static inline int eg_dir_prefix(const char *rule, const char *path)
{
	size_t n;

	if (!rule || !path || rule[0] != '/')
		return 0;
	if (strcmp(rule, "/") == 0)
		return 1;
	n = strlen(rule);
	if (strncmp(path, rule, n) != 0)
		return 0;
	return path[n] == '\0' || path[n] == '/';
}

static inline int scope_bind_one(struct scope_set *s, __u8 kind, const char *path,
				const char *mountinfo)
{
	char upper[EG_DEEP_PATH_LEN];
	__u32 dev = 0;
	__u64 ino = 0;
	int added = 0;

	if (scope_stat_ino(path, &dev, &ino) == 0) {
		if (scope_add_ino(s, kind, dev, ino) == 0)
			added++;
	} else {
		fprintf(stderr, "scope: %s did not stat; that rule fails open\n", path);
	}
	if (mountinfo &&
	    eg_overlay_upper_for(mountinfo, path, upper, sizeof(upper)) == 0 &&
	    scope_stat_ino(upper, &dev, &ino) == 0 &&
	    scope_add_ino(s, kind, dev, ino) == 0)
		added++;
	return added;
}

/* Stat each rule. Also record overlay upperdir and the inode of every
 * mountpoint that sits under a rule, so a walk that stops at that mount
 * still matches. Host `/` is recorded separately and is not a watch.
 */
static inline int scope_bind_inos(struct scope_set *s)
{
	FILE *fp;
	char line[1024];
	char *text = NULL;
	size_t text_len = 0, text_cap = 0;
	__u32 i;
	int added = 0;
	__u32 dev = 0;
	__u64 ino = 0;

	if (!s)
		return -EINVAL;
	if (scope_stat_ino("/", &dev, &ino) == 0) {
		s->cfg.host_root_dev = dev;
		s->cfg.host_root_ino = ino;
	}
	fp = fopen("/proc/self/mountinfo", "re");
	if (fp) {
		while (fgets(line, sizeof(line), fp)) {
			size_t n = strlen(line);
			char *grown;

			if (text_len + n + 1 > text_cap) {
				size_t cap = text_cap ? text_cap * 2 : 8192;

				while (cap < text_len + n + 1)
					cap *= 2;
				grown = realloc(text, cap);
				if (!grown)
					break;
				text = grown;
				text_cap = cap;
			}
			memcpy(text + text_len, line, n);
			text_len += n;
			text[text_len] = '\0';
		}
		fclose(fp);
	}
	for (i = 0; i < s->cfg.npath && i < EG_SCOPE_RULES; i++) {
		char path[EG_DEEP_PATH_LEN];

		if (scope_rule_path(&s->paths[i], path, sizeof(path)) != 0)
			continue;
		added += scope_bind_one(s, s->paths[i].kind, path, text);
	}
	for (i = 0; i < s->ndeep; i++)
		added += scope_bind_one(s, s->deep_kind[i], s->deep_path[i], text);
	if (text) {
		const char *linep = text;

		while (*linep) {
			const char *nl = strchr(linep, '\n');
			char row[1024];
			size_t len = nl ? (size_t)(nl - linep) : strlen(linep);
			char *save = NULL;
			char *tok, *mnt = NULL;
			int field = 0;
			char mnt_path[EG_DEEP_PATH_LEN];
			size_t best = 0;
			__u8 best_kind = 0;

			if (len >= sizeof(row))
				len = sizeof(row) - 1;
			memcpy(row, linep, len);
			row[len] = '\0';
			linep = nl ? nl + 1 : linep + len;
			for (tok = strtok_r(row, " ", &save); tok;
			     tok = strtok_r(NULL, " ", &save)) {
				if (strcmp(tok, "-") == 0)
					break;
				field++;
				if (field == 5)
					mnt = tok;
			}
			if (!mnt || eg_unescape_octal(mnt, NULL, mnt_path, sizeof(mnt_path)) != 0)
				continue;
			if (strcmp(mnt_path, "/") == 0)
				continue;
			for (i = 0; i < s->cfg.npath && i < EG_SCOPE_RULES; i++) {
				char path[EG_DEEP_PATH_LEN];

				if (scope_rule_path(&s->paths[i], path, sizeof(path)) != 0)
					continue;
				if (!eg_dir_prefix(path, mnt_path))
					continue;
				if (strlen(path) >= best) {
					best = strlen(path);
					best_kind = s->paths[i].kind;
				}
			}
			for (i = 0; i < s->ndeep; i++) {
				if (!eg_dir_prefix(s->deep_path[i], mnt_path))
					continue;
				if (strlen(s->deep_path[i]) >= best) {
					best = strlen(s->deep_path[i]);
					best_kind = s->deep_kind[i];
				}
			}
			if (!best)
				continue;
			if (scope_stat_ino(mnt_path, &dev, &ino) == 0 &&
			    scope_add_ino(s, best_kind, dev, ino) == 0)
				added++;
		}
	}
	free(text);
	return added;
}

static inline int scope_add_path(struct scope_set *s, __u8 kind, const char *path)
{
	struct eg_walk w;
	struct eg_path_rule *r;
	int err;
	__u8 i;

	if (!s || (kind != EG_PATH_WATCH && kind != EG_PATH_IGNORE &&
		   kind != EG_PATH_CANARY))
		return -EINVAL;
	err = eg_walk_from_path(path, &w);
	if (err == -E2BIG || err == -ENAMETOOLONG)
		return scope_add_deep(s, kind, path);
	if (err)
		return err;
	if (s->cfg.npath >= EG_SCOPE_RULES)
		return -ENOSPC;
	r = &s->paths[s->cfg.npath];
	memset(r, 0, sizeof(*r));
	r->kind = kind;
	r->ncomp = w.n;
	r->prefix_hash = w.prefix_hash[w.n - 1];
	for (i = 0; i < EG_SCOPE_DEPTH; i++) {
		if (i >= w.n)
			break;
		memcpy(r->comp[i], w.comp[i], EG_SCOPE_COMP_LEN);
		r->len[i] = w.len[i];
	}
	s->cfg.npath++;
	s->cfg.path_filter = 1;
	if (kind == EG_PATH_WATCH)
		s->cfg.nwatch++;
	return 0;
}

static inline int scope_add_comm(struct scope_set *s, __u8 kind, const char *name)
{
	struct eg_proc_rule *r;
	size_t n;

	if (!s || !name || !name[0])
		return -EINVAL;
	if (kind != EG_PROC_IGNORE && kind != EG_PROC_NOFREEZE)
		return -EINVAL;
	n = strlen(name);
	if (n >= EG_COMM_LEN)
		return -ENAMETOOLONG;
	if (s->cfg.nproc >= EG_PROC_RULES)
		return -ENOSPC;
	r = &s->procs[s->cfg.nproc];
	memset(r, 0, sizeof(*r));
	r->kind = kind;
	r->has_comm = 1;
	memcpy(r->comm, name, n);
	s->cfg.nproc++;
	return 0;
}

static inline int scope_add_exe(struct scope_set *s, __u8 kind, const char *path)
{
	struct eg_walk w;
	struct eg_proc_rule *r;
	char buf[EG_DEEP_PATH_LEN];
	struct stat st;
	int err, prefix = 0;
	size_t n;
	__u8 i;

	if (!s || !path || (kind != EG_PROC_IGNORE && kind != EG_PROC_NOFREEZE))
		return -EINVAL;
	n = strlen(path);
	if (n == 0 || n >= sizeof(buf))
		return -ENAMETOOLONG;
	memcpy(buf, path, n + 1);
	if (n > 1 && buf[n - 1] == '/') {
		buf[--n] = '\0';
		prefix = 1;
	} else if (stat(buf, &st) == 0 && S_ISDIR(st.st_mode)) {
		prefix = 1;
	}
	err = eg_walk_from_path(buf, &w);
	if (err)
		return err;
	if (s->cfg.nproc >= EG_PROC_RULES)
		return -ENOSPC;
	r = &s->procs[s->cfg.nproc];
	memset(r, 0, sizeof(*r));
	r->kind = kind;
	r->has_exe = 1;
	r->exe_prefix = prefix ? 1 : 0;
	r->exe_n = w.n;
	r->exe_hash = w.prefix_hash[w.n - 1];
	for (i = 0; i < EG_SCOPE_DEPTH; i++) {
		if (i >= w.n)
			break;
		memcpy(r->exe[i], w.comp[i], EG_SCOPE_COMP_LEN);
		r->exe_len[i] = w.len[i];
	}
	s->cfg.nproc++;
	s->cfg.check_exe = 1;
	return 0;
}

static inline int scope_add_cgroup_id(struct scope_set *s, __u8 kind, __u64 id)
{
	struct eg_proc_rule *r;

	if (!s || id == 0)
		return -EINVAL;
	if (kind != EG_PROC_IGNORE && kind != EG_PROC_NOFREEZE)
		return -EINVAL;
	if (s->cfg.nproc >= EG_PROC_RULES)
		return -ENOSPC;
	r = &s->procs[s->cfg.nproc];
	memset(r, 0, sizeof(*r));
	r->kind = kind;
	r->has_cgroup = 1;
	r->cgroup_id = id;
	s->cfg.nproc++;
	s->cfg.check_cgroup = 1;
	return 0;
}

/* Numeric id, or a cgroup directory (inode number, which v2 reports). */
static inline int scope_add_cgroup_spec(struct scope_set *s, __u8 kind,
					const char *spec)
{
	char path[512];
	struct stat st;
	const char *p;
	__u64 id = 0;

	if (!spec || !spec[0])
		return -EINVAL;
	for (p = spec; *p; p++) {
		if (*p < '0' || *p > '9')
			break;
	}
	if (*p == '\0') {
		id = (__u64)strtoull(spec, NULL, 10);
		return scope_add_cgroup_id(s, kind, id);
	}
	if (spec[0] == '/') {
		if (stat(spec, &st) != 0)
			return -errno;
		return scope_add_cgroup_id(s, kind, (__u64)st.st_ino);
	}
	snprintf(path, sizeof(path), "/sys/fs/cgroup/%s", spec);
	if (stat(path, &st) != 0)
		return -errno;
	return scope_add_cgroup_id(s, kind, (__u64)st.st_ino);
}

static inline int scope_path_keep(const struct scope_set *s,
				  const struct eg_walk *w)
{
	int canary = 0, ignored = 0, watched = 0;
	__u32 i;

	if (!s || !s->cfg.path_filter)
		return 1;
	/* Unresolved or past the component cap: fail open. */
	if (!w || !w->from_root)
		return 1;
	for (i = 0; i < s->cfg.npath && i < EG_SCOPE_RULES; i++) {
		const struct eg_path_rule *r = &s->paths[i];

		if (!eg_path_is_prefix(r, w))
			continue;
		if (r->kind == EG_PATH_CANARY)
			canary = 1;
		else if (r->kind == EG_PATH_IGNORE)
			ignored = 1;
		else if (r->kind == EG_PATH_WATCH)
			watched = 1;
	}
	return eg_scope_decide(canary, ignored, watched, s->cfg.nwatch,
			       s->cfg.path_filter);
}

static inline int scope_proc_kind(const struct scope_set *s, const char *comm,
				  const struct eg_walk *exe, int have_exe,
				  __u64 cg, int have_cg)
{
	int kind = EG_PROC_TRACK;
	__u32 i;

	if (!s)
		return EG_PROC_TRACK;
	for (i = 0; i < s->cfg.nproc && i < EG_PROC_RULES; i++) {
		int add = eg_proc_rule_applies(&s->procs[i], comm, exe, have_exe,
					       cg, have_cg);

		kind = eg_proc_combine(kind, add);
		if (kind == EG_PROC_IGNORE)
			return kind;
	}
	return kind;
}

/* 1 when an IGNORE decision is produced only by comm rules. Exe or cgroup
 * IGNORE is not overridden. 0 when nothing is ignored or a harder rule matches.
 * allow-comm is spoofable; callers that must not be silenced (canaries) use this.
 */
static inline int scope_ignore_is_comm_only(const struct scope_set *s,
					    const char *comm,
					    const struct eg_walk *exe,
					    int have_exe, __u64 cg, int have_cg)
{
	int saw = 0;
	__u32 i;

	if (!s)
		return 0;
	for (i = 0; i < s->cfg.nproc && i < EG_PROC_RULES; i++) {
		const struct eg_proc_rule *r = &s->procs[i];
		int add = eg_proc_rule_applies(r, comm, exe, have_exe, cg,
					       have_cg);

		if (add != EG_PROC_IGNORE)
			continue;
		saw = 1;
		if (!r->has_comm || r->has_exe || r->has_cgroup)
			return 0;
	}
	return saw;
}

/* 1 if any matching rule is nofreeze, even when ignore also matches.
 * Canary handling overrides comm-only ignore and still honors nofreeze.
 */
static inline int scope_nofreeze_applies(const struct scope_set *s,
					 const char *comm,
					 const struct eg_walk *exe,
					 int have_exe, __u64 cg, int have_cg)
{
	__u32 i;

	if (!s)
		return 0;
	for (i = 0; i < s->cfg.nproc && i < EG_PROC_RULES; i++) {
		if (eg_proc_rule_applies(&s->procs[i], comm, exe, have_exe, cg,
					 have_cg) == EG_PROC_NOFREEZE)
			return 1;
	}
	return 0;
}

struct eg_match_desc {
	char via[24];
	char name[128];
	char action[16];
};

static inline void scope_exe_fmt(const struct eg_proc_rule *r, char *out,
				 size_t out_sz)
{
	size_t o = 0;
	__u8 i;

	if (!out || out_sz == 0)
		return;
	out[0] = '\0';
	if (!r)
		return;
	for (i = 0; i < r->exe_n && i < EG_SCOPE_DEPTH; i++) {
		__u8 n = r->exe_len[i];

		if (n >= EG_SCOPE_COMP_LEN)
			n = EG_SCOPE_COMP_LEN - 1;
		if (o + 1 >= out_sz)
			break;
		out[o++] = '/';
		if (o + n >= out_sz)
			n = (__u8)(out_sz - o - 1);
		memcpy(out + o, r->exe[i], n);
		o += n;
	}
	if (r->exe_prefix && o + 1 < out_sz)
		out[o++] = '/';
	out[o] = '\0';
}

/* First nofreeze rule, else the first ignore. 0 when a rule matched. */
static inline int scope_match_desc(const struct scope_set *s, const char *comm,
				   const struct eg_walk *exe, int have_exe,
				   __u64 cg, int have_cg, struct eg_match_desc *out)
{
	const struct eg_proc_rule *nofreeze = NULL;
	const struct eg_proc_rule *ignore = NULL;
	const struct eg_proc_rule *hit;
	__u32 i;

	if (!out)
		return -EINVAL;
	memset(out, 0, sizeof(*out));
	if (!s)
		return -ENOENT;
	for (i = 0; i < s->cfg.nproc && i < EG_PROC_RULES; i++) {
		const struct eg_proc_rule *r = &s->procs[i];
		int add = eg_proc_rule_applies(r, comm, exe, have_exe, cg, have_cg);

		if (add == EG_PROC_NOFREEZE && !nofreeze)
			nofreeze = r;
		else if (add == EG_PROC_IGNORE && !ignore)
			ignore = r;
	}
	hit = nofreeze ? nofreeze : ignore;
	if (!hit)
		return -ENOENT;
	if (hit->has_exe) {
		snprintf(out->via, sizeof(out->via), "allow-exe");
		scope_exe_fmt(hit, out->name, sizeof(out->name));
	} else if (hit->has_cgroup) {
		snprintf(out->via, sizeof(out->via), "allow-cgroup");
		snprintf(out->name, sizeof(out->name), "%llu",
			 (unsigned long long)hit->cgroup_id);
	} else if (hit->has_comm) {
		snprintf(out->via, sizeof(out->via), "allow-comm");
		snprintf(out->name, sizeof(out->name), "%s", hit->comm);
	} else {
		snprintf(out->via, sizeof(out->via), "allow");
	}
	snprintf(out->action, sizeof(out->action), "%s",
		 hit->kind == EG_PROC_NOFREEZE ? "nofreeze" : "ignore");
	return 0;
}

static inline int scope_parse_mode(const char *mode, __u8 *kind)
{
	if (!mode || !kind)
		return -EINVAL;
	if (strcmp(mode, "ignore") == 0) {
		*kind = EG_PROC_IGNORE;
		return 0;
	}
	if (strcmp(mode, "nofreeze") == 0) {
		*kind = EG_PROC_NOFREEZE;
		return 0;
	}
	return -EINVAL;
}

/* One logical line. Blank lines and '#' comments return 0. */
static inline int scope_parse_line(struct scope_set *s, const char *line)
{
	char buf[768];
	char *tok[4];
	char *p;
	int ntok = 0;
	__u8 kind;
	size_t n;

	if (!s || !line)
		return -EINVAL;
	n = strlen(line);
	if (n >= sizeof(buf))
		return -ENAMETOOLONG;
	memcpy(buf, line, n + 1);
	p = buf;
	while (*p && isspace((unsigned char)*p))
		p++;
	if (*p == '\0' || *p == '#')
		return 0;
	while (*p && ntok < 4) {
		tok[ntok++] = p;
		while (*p && !isspace((unsigned char)*p))
			p++;
		if (*p) {
			*p++ = '\0';
			while (*p && isspace((unsigned char)*p))
				p++;
		}
	}
	if (ntok == 0)
		return 0;
	if (strcmp(tok[0], "watch") == 0 && ntok == 2)
		return scope_add_path(s, EG_PATH_WATCH, tok[1]);
	if (strcmp(tok[0], "ignore") == 0 && ntok == 2)
		return scope_add_path(s, EG_PATH_IGNORE, tok[1]);
	if (strcmp(tok[0], "canary") == 0 && ntok == 2)
		return scope_add_path(s, EG_PATH_CANARY, tok[1]);
	if (ntok != 3)
		return -EINVAL;
	if (scope_parse_mode(tok[2], &kind) != 0)
		return -EINVAL;
	if (strcmp(tok[0], "allow-comm") == 0)
		return scope_add_comm(s, kind, tok[1]);
	if (strcmp(tok[0], "allow-exe") == 0)
		return scope_add_exe(s, kind, tok[1]);
	if (strcmp(tok[0], "allow-cgroup") == 0)
		return scope_add_cgroup_spec(s, kind, tok[1]);
	return -EINVAL;
}

static inline int scope_parse_buffer(struct scope_set *s, const char *text)
{
	char line[768];
	const char *p;
	int err;

	if (!s || !text)
		return -EINVAL;
	p = text;
	while (*p) {
		size_t n = 0;

		while (p[n] && p[n] != '\n' && n + 1 < sizeof(line))
			n++;
		if (p[n] && p[n] != '\n')
			return -ENAMETOOLONG;
		memcpy(line, p, n);
		line[n] = '\0';
		if (n && line[n - 1] == '\r')
			line[n - 1] = '\0';
		err = scope_parse_line(s, line);
		if (err)
			return err;
		p += n;
		if (*p == '\n')
			p++;
	}
	return 0;
}

static inline int scope_parse_file(struct scope_set *s, const char *path)
{
	FILE *fp;
	char line[768];

	if (!s || !path)
		return -EINVAL;
	fp = fopen(path, "r");
	if (!fp)
		return -errno;
	while (fgets(line, sizeof(line), fp)) {
		size_t n = strlen(line);
		int err;

		if (n && line[n - 1] != '\n' && !feof(fp)) {
			fclose(fp);
			return -ENAMETOOLONG;
		}
		err = scope_parse_line(s, line);
		if (err) {
			fclose(fp);
			return err;
		}
	}
	fclose(fp);
	return 0;
}

/*
 * Opt-in desktop preset. Not the daemon default: a noise study still sees
 * every regular file until this (or a config) is selected.
 *
 * Watch home and the usual persistent trees. Ignore scratch and caches.
 * Score browsers, never freeze them. Ignore indexer/package comms entirely.
 * Canary directories added later still match under an ignored parent.
 */
static inline int scope_apply_workstation(struct scope_set *s)
{
	static const char *watch[] = {
		"/home", "/root", "/etc", "/opt", "/srv", "/var/lib",
	};
	static const char *ignore[] = {
		"/tmp", "/var/tmp", "/run", "/dev/shm", "/var/cache", "/var/log",
	};
	static const char *nofreeze[] = {
		"firefox", "firefox-esr", "chrome", "chromium", "systemd-journal",
	};
	static const char *drop[] = {
		"updatedb", "apt", "dpkg", "00-header", "storage-driver",
		"containers-stor",
	};
	static const char *drop_exe[] = {
		"/usr/bin/podman",
		"/usr/bin/fuse-overlayfs",
	};
	unsigned i;
	int err;

	if (!s)
		return -EINVAL;
	for (i = 0; i < sizeof(watch) / sizeof(watch[0]); i++) {
		err = scope_add_path(s, EG_PATH_WATCH, watch[i]);
		if (err)
			return err;
	}
	for (i = 0; i < sizeof(ignore) / sizeof(ignore[0]); i++) {
		err = scope_add_path(s, EG_PATH_IGNORE, ignore[i]);
		if (err)
			return err;
	}
	for (i = 0; i < sizeof(nofreeze) / sizeof(nofreeze[0]); i++) {
		err = scope_add_comm(s, EG_PROC_NOFREEZE, nofreeze[i]);
		if (err)
			return err;
	}
	for (i = 0; i < sizeof(drop) / sizeof(drop[0]); i++) {
		err = scope_add_comm(s, EG_PROC_IGNORE, drop[i]);
		if (err)
			return err;
	}
	for (i = 0; i < sizeof(drop_exe) / sizeof(drop_exe[0]); i++) {
		err = scope_add_exe(s, EG_PROC_IGNORE, drop_exe[i]);
		if (err)
			return err;
	}
	err = scope_add_exe(s, EG_PROC_IGNORE, "/etc/update-motd.d/");
	if (err)
		return err;
	return scope_add_path(s, EG_PATH_IGNORE, "/etc/update-motd.d");
}

/*
 * Opt-in server preset. Same scratch ignores and image-extract / motd
 * allowlists as workstation, without desktop browser nofreeze. Watch
 * persistent service trees, not /home.
 */
static inline int scope_apply_server(struct scope_set *s)
{
	static const char *watch[] = {
		"/root", "/etc", "/opt", "/srv", "/var/lib",
	};
	static const char *ignore[] = {
		"/tmp", "/var/tmp", "/run", "/dev/shm", "/var/cache", "/var/log",
	};
	static const char *nofreeze[] = { "systemd-journal" };
	static const char *drop[] = {
		"updatedb", "apt", "dpkg", "00-header", "storage-driver",
		"containers-stor",
	};
	static const char *drop_exe[] = {
		"/usr/bin/podman",
		"/usr/bin/fuse-overlayfs",
	};
	unsigned i;
	int err;

	if (!s)
		return -EINVAL;
	for (i = 0; i < sizeof(watch) / sizeof(watch[0]); i++) {
		err = scope_add_path(s, EG_PATH_WATCH, watch[i]);
		if (err)
			return err;
	}
	for (i = 0; i < sizeof(ignore) / sizeof(ignore[0]); i++) {
		err = scope_add_path(s, EG_PATH_IGNORE, ignore[i]);
		if (err)
			return err;
	}
	for (i = 0; i < sizeof(nofreeze) / sizeof(nofreeze[0]); i++) {
		err = scope_add_comm(s, EG_PROC_NOFREEZE, nofreeze[i]);
		if (err)
			return err;
	}
	for (i = 0; i < sizeof(drop) / sizeof(drop[0]); i++) {
		err = scope_add_comm(s, EG_PROC_IGNORE, drop[i]);
		if (err)
			return err;
	}
	for (i = 0; i < sizeof(drop_exe) / sizeof(drop_exe[0]); i++) {
		err = scope_add_exe(s, EG_PROC_IGNORE, drop_exe[i]);
		if (err)
			return err;
	}
	err = scope_add_exe(s, EG_PROC_IGNORE, "/etc/update-motd.d/");
	if (err)
		return err;
	return scope_add_path(s, EG_PATH_IGNORE, "/etc/update-motd.d");
}

#endif /* ENTROPY_GUARD_SCOPE_PARSE_H */
