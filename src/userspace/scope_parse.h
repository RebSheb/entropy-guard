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
	int err;
	__u8 i;

	if (!s || (kind != EG_PROC_IGNORE && kind != EG_PROC_NOFREEZE))
		return -EINVAL;
	err = eg_walk_from_path(path, &w);
	if (err)
		return err;
	if (s->cfg.nproc >= EG_PROC_RULES)
		return -ENOSPC;
	r = &s->procs[s->cfg.nproc];
	memset(r, 0, sizeof(*r));
	r->kind = kind;
	r->has_exe = 1;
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
	static const char *drop[] = { "updatedb", "apt", "dpkg" };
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
	return 0;
}

#endif /* ENTROPY_GUARD_SCOPE_PARSE_H */
