/* SPDX-License-Identifier: Dual BSD/GPL
 *
 * Host-first policy parser and matcher.
 *
 * Copyright (c) 2026. All rights reserved. Personal project; not open source.
 */

#include <ctype.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#include "policy.h"
#include "scope_parse.h"

void policy_set_init(struct policy_set *p)
{
	if (!p)
		return;
	memset(p, 0, sizeof(*p));
}

const char *policy_hook_name(__u8 hook)
{
	switch (hook) {
	case EG_HOOK_ANY:
		return "any";
	case EG_HOOK_WRITE:
		return "write";
	case EG_HOOK_REWRITE:
		return "lsm.file_permission";
	case EG_HOOK_RENAME:
		return "lsm.inode_rename";
	case EG_HOOK_UNLINK:
		return "lsm.inode_unlink";
	case EG_HOOK_CANARY:
		return "canary";
	case EG_HOOK_OPEN:
		return "lsm.file_open";
	case EG_HOOK_READ_OVERWRITE:
		return "lsm.read_overwrite";
	case EG_HOOK_MMAP:
		return "lsm.mmap_file";
	default:
		return "unknown";
	}
}

const char *policy_action_name(__u8 action)
{
	switch (action) {
	case EG_ACT_LOG:
		return "log";
	case EG_ACT_IGNORE:
		return "ignore";
	case EG_ACT_SCORE:
		return "score";
	case EG_ACT_NOFREEZE:
		return "nofreeze";
	case EG_ACT_DENY:
		return "deny";
	case EG_ACT_FREEZE:
		return "freeze";
	default:
		return "none";
	}
}

int policy_parse_hook(const char *name, __u8 *hook)
{
	if (!name || !hook)
		return -EINVAL;
	if (strcmp(name, "any") == 0 || strcmp(name, "*") == 0) {
		*hook = EG_HOOK_ANY;
		return 0;
	}
	if (strcmp(name, "write") == 0) {
		*hook = EG_HOOK_WRITE;
		return 0;
	}
	if (strcmp(name, "lsm.file_permission") == 0 ||
	    strcmp(name, "rewrite") == 0) {
		*hook = EG_HOOK_REWRITE;
		return 0;
	}
	if (strcmp(name, "lsm.inode_rename") == 0 ||
	    strcmp(name, "rename") == 0) {
		*hook = EG_HOOK_RENAME;
		return 0;
	}
	if (strcmp(name, "lsm.inode_unlink") == 0 ||
	    strcmp(name, "unlink") == 0) {
		*hook = EG_HOOK_UNLINK;
		return 0;
	}
	if (strcmp(name, "canary") == 0) {
		*hook = EG_HOOK_CANARY;
		return 0;
	}
	if (strcmp(name, "lsm.file_open") == 0 || strcmp(name, "open") == 0) {
		*hook = EG_HOOK_OPEN;
		return 0;
	}
	if (strcmp(name, "lsm.read_overwrite") == 0 ||
	    strcmp(name, "read_overwrite") == 0) {
		*hook = EG_HOOK_READ_OVERWRITE;
		return 0;
	}
	if (strcmp(name, "lsm.mmap_file") == 0 || strcmp(name, "mmap") == 0) {
		*hook = EG_HOOK_MMAP;
		return 0;
	}
	return -EINVAL;
}

int policy_parse_action(const char *name, __u8 *action)
{
	if (!name || !action)
		return -EINVAL;
	if (strcmp(name, "log") == 0) {
		*action = EG_ACT_LOG;
		return 0;
	}
	if (strcmp(name, "ignore") == 0) {
		*action = EG_ACT_IGNORE;
		return 0;
	}
	if (strcmp(name, "score") == 0) {
		*action = EG_ACT_SCORE;
		return 0;
	}
	if (strcmp(name, "nofreeze") == 0) {
		*action = EG_ACT_NOFREEZE;
		return 0;
	}
	if (strcmp(name, "deny") == 0) {
		*action = EG_ACT_DENY;
		return 0;
	}
	if (strcmp(name, "freeze") == 0) {
		*action = EG_ACT_FREEZE;
		return 0;
	}
	return -EINVAL;
}

int policy_selector_empty(const struct eg_policy_rule *r)
{
	if (!r)
		return 1;
	return !r->has_path && !r->has_binary && !r->has_cgroup && !r->has_uid &&
	       !r->has_container && !r->has_tgid;
}

int policy_has_action(const struct policy_set *p, __u8 action)
{
	unsigned i;

	if (!p)
		return 0;
	for (i = 0; i < p->nrules; i++) {
		if (p->rules[i].action == action)
			return 1;
	}
	return 0;
}

int policy_rule_has_tgid(const struct eg_policy_rule *r)
{
	return r && r->has_tgid;
}

int policy_selector_hard(const struct policy_set *p,
			 const struct policy_match *m)
{
	const struct eg_policy_rule *r;

	if (!p || !m || !m->matched || m->index >= p->nrules)
		return 0;
	r = &p->rules[m->index];
	return r->has_binary || r->has_cgroup || r->has_uid || r->has_tgid ||
	       r->has_container;
}

__u8 policy_effective_action(__u8 action, int freeze_on, int deny_on)
{
	if (action == EG_ACT_FREEZE && !freeze_on)
		return EG_ACT_SCORE;
	if (action == EG_ACT_DENY && !deny_on)
		return EG_ACT_SCORE;
	return action;
}

static int copy_field(char *dst, size_t dst_sz, const char *src)
{
	size_t n;

	if (!dst || dst_sz == 0 || !src)
		return -EINVAL;
	n = strlen(src);
	if (n == 0 || n >= dst_sz)
		return -ENAMETOOLONG;
	memcpy(dst, src, n + 1);
	return 0;
}

static int k8s_key(const char *key)
{
	static const char *bad[] = {
		"namespace",	 "pod",		"workload",    "hostSelector",
		"matchNamespaces", "matchNamespace", "podSelector", "labels",
		"kubernetes",	 "crd",
	};
	unsigned i;

	if (!key)
		return 0;
	for (i = 0; i < sizeof(bad) / sizeof(bad[0]); i++) {
		if (strcmp(key, bad[i]) == 0)
			return 1;
	}
	return 0;
}

static void trim_inplace(char *s)
{
	char *e;
	char *p = s;

	if (!s)
		return;
	while (*p && isspace((unsigned char)*p))
		p++;
	if (p != s)
		memmove(s, p, strlen(p) + 1);
	e = s + strlen(s);
	while (e > s && isspace((unsigned char)e[-1]))
		e--;
	*e = '\0';
}

static int unquote(char *s)
{
	size_t n;

	if (!s)
		return -EINVAL;
	n = strlen(s);
	if (n >= 2 && ((s[0] == '"' && s[n - 1] == '"') ||
		       (s[0] == '\'' && s[n - 1] == '\''))) {
		s[n - 1] = '\0';
		memmove(s, s + 1, n - 1);
	}
	return 0;
}

static int parse_u32(const char *s, __u32 *out)
{
	char *end = NULL;
	unsigned long v;

	if (!s || !out || !s[0])
		return -EINVAL;
	errno = 0;
	v = strtoul(s, &end, 10);
	if (errno == ERANGE || !end || end == s || *end || v > 0xffffffffUL)
		return -EINVAL;
	*out = (__u32)v;
	return 0;
}

static int parse_u64(const char *s, __u64 *out)
{
	char *end = NULL;
	unsigned long long v;

	if (!s || !out || !s[0])
		return -EINVAL;
	errno = 0;
	v = strtoull(s, &end, 10);
	if (errno == ERANGE || !end || end == s || *end)
		return -EINVAL;
	*out = (__u64)v;
	return 0;
}

/* Absolute path: collapse //, strip a trailing slash, reject . and ... */
int policy_normalize_path(char *dst, size_t dst_sz, const char *src)
{
	size_t o = 0;
	const char *p;

	if (!dst || dst_sz < 2 || !src || src[0] != '/')
		return -EINVAL;
	p = src;
	dst[o++] = '/';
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
		if (len == 1 && start[0] == '.')
			return -EINVAL;
		if (len == 2 && start[0] == '.' && start[1] == '.')
			return -EINVAL;
		if (o > 1) {
			if (o + 1 >= dst_sz)
				return -ENAMETOOLONG;
			dst[o++] = '/';
		}
		if (o + len >= dst_sz)
			return -ENAMETOOLONG;
		memcpy(dst + o, start, len);
		o += len;
	}
	dst[o] = '\0';
	return 0;
}

static int bind_cgroup_spec(struct eg_policy_rule *r)
{
	char path[EG_POLICY_CG + 16];
	struct stat st;
	const char *p;

	if (!r || !r->has_cgroup)
		return 0;
	for (p = r->cgroup; *p; p++) {
		if (*p < '0' || *p > '9')
			break;
	}
	if (*p == '\0') {
		if (parse_u64(r->cgroup, &r->cgroup_id) != 0 || r->cgroup_id == 0)
			return -EINVAL;
		return 0;
	}
	if (r->cgroup[0] == '/')
		snprintf(path, sizeof(path), "%s", r->cgroup);
	else
		snprintf(path, sizeof(path), "/sys/fs/cgroup/%s", r->cgroup);
	if (stat(path, &st) != 0)
		return 0; /* keep the path; match by string at runtime */
	r->cgroup_id = (__u64)st.st_ino;
	return 0;
}

static int finish_rule(struct policy_set *p, struct eg_policy_rule *r)
{
	int err;

	if (!p || !r)
		return -EINVAL;
	if (!r->name[0])
		return -EINVAL;
	if (r->action == EG_ACT_NONE)
		return -EINVAL;
	if (r->action == EG_ACT_IGNORE && policy_selector_empty(r))
		return -EPERM; /* selector-less ignore would drop every event */
	if ((r->action == EG_ACT_DENY || r->action == EG_ACT_FREEZE) &&
	    policy_selector_empty(r))
		return -EPERM; /* blanket deny/freeze refused */
	if (r->has_path) {
		char norm[EG_POLICY_PATH];

		if (policy_normalize_path(norm, sizeof(norm), r->path) != 0)
			return -EINVAL;
		memcpy(r->path, norm, strlen(norm) + 1);
	}
	if (r->has_binary) {
		char norm[EG_POLICY_BIN];
		size_t n = strlen(r->binary);
		int prefix = r->binary_prefix;

		if (n > 1 && r->binary[n - 1] == '/') {
			r->binary[n - 1] = '\0';
			prefix = 1;
		}
		if (policy_normalize_path(norm, sizeof(norm), r->binary) != 0)
			return -EINVAL;
		memcpy(r->binary, norm, strlen(norm) + 1);
		r->binary_prefix = prefix ? 1 : 0;
	}
	if ((r->action == EG_ACT_DENY || r->action == EG_ACT_FREEZE ||
	     r->action == EG_ACT_IGNORE) &&
	    r->has_path && strcmp(r->path, "/") == 0 && !r->has_binary &&
	    !r->has_cgroup && !r->has_uid && !r->has_container && !r->has_tgid)
		return -EPERM; /* path:/ is a blanket selector */
	err = bind_cgroup_spec(r);
	if (err)
		return err;
	if (p->nrules >= EG_POLICY_RULES)
		return -ENOSPC;
	p->rules[p->nrules++] = *r;
	return 0;
}

static int text_has_nul(const char *text, size_t len)
{
	size_t i;

	if (!text)
		return 0;
	for (i = 0; i < len; i++) {
		if (text[i] == '\0')
			return 1;
	}
	return 0;
}

static int apply_selector(struct eg_policy_rule *r, const char *key,
			  const char *val)
{
	size_t n;

	if (!r || !key || !val)
		return -EINVAL;
	if (k8s_key(key))
		return -EINVAL;
	if (strcmp(key, "path") == 0) {
		if (copy_field(r->path, sizeof(r->path), val) != 0)
			return -ENAMETOOLONG;
		r->has_path = 1;
		return 0;
	}
	if (strcmp(key, "binary") == 0) {
		if (copy_field(r->binary, sizeof(r->binary), val) != 0)
			return -ENAMETOOLONG;
		n = strlen(r->binary);
		if (n > 1 && r->binary[n - 1] == '/')
			r->binary_prefix = 1;
		r->has_binary = 1;
		return 0;
	}
	if (strcmp(key, "cgroup") == 0) {
		if (copy_field(r->cgroup, sizeof(r->cgroup), val) != 0)
			return -ENAMETOOLONG;
		r->has_cgroup = 1;
		return 0;
	}
	if (strcmp(key, "uid") == 0) {
		if (parse_u32(val, &r->uid) != 0)
			return -EINVAL;
		r->has_uid = 1;
		return 0;
	}
	if (strcmp(key, "tgid") == 0) {
		if (parse_u32(val, &r->tgid) != 0 || r->tgid == 0)
			return -EINVAL;
		r->has_tgid = 1;
		return 0;
	}
	if (strcmp(key, "container") == 0 || strcmp(key, "container_id") == 0) {
		if (copy_field(r->container, sizeof(r->container), val) != 0)
			return -ENAMETOOLONG;
		r->has_container = 1;
		return 0;
	}
	return -EINVAL;
}

static int apply_top(struct eg_policy_rule *r, const char *key, const char *val,
		     int *in_selector, int *hook_set)
{
	if (!r || !key || !val || !in_selector || !hook_set)
		return -EINVAL;
	if (k8s_key(key))
		return -EINVAL;
	if (strcmp(key, "name") == 0)
		return copy_field(r->name, sizeof(r->name), val);
	if (strcmp(key, "hook") == 0) {
		if (policy_parse_hook(val, &r->hook) != 0)
			return -EINVAL;
		*hook_set = 1;
		return 0;
	}
	if (strcmp(key, "action") == 0)
		return policy_parse_action(val, &r->action);
	if (strcmp(key, "selector") == 0) {
		if (val[0])
			return -EINVAL;
		*in_selector = 1;
		return 0;
	}
	return -EINVAL;
}

int policy_parse_buffer(struct policy_set *p, const char *text)
{
	struct eg_policy_rule cur;
	char line[768];
	const char *s;
	int in_rule = 0;
	int in_selector = 0;
	int hook_set = 0;
	int err;

	if (!p || !text)
		return -EINVAL;
	memset(&cur, 0, sizeof(cur));
	s = text;
	while (*s) {
		size_t n = 0;
		char *colon;
		char *key;
		char *val;
		int indent = 0;
		int list = 0;

		while (s[n] && s[n] != '\n' && n + 1 < sizeof(line))
			n++;
		if (s[n] && s[n] != '\n')
			return -ENAMETOOLONG;
		memcpy(line, s, n);
		line[n] = '\0';
		if (n && line[n - 1] == '\r')
			line[n - 1] = '\0';
		s += n;
		if (*s == '\n')
			s++;

		{
			char *hash = strchr(line, '#');

			if (hash)
				*hash = '\0';
		}
		while (line[indent] == ' ')
			indent++;
		key = line + indent;
		trim_inplace(key);
		if (!key[0])
			continue;
		if (strcmp(key, "rules:") == 0 || strcmp(key, "---") == 0)
			continue;
		if (key[0] == '-' && (key[1] == ' ' || key[1] == '\0')) {
			list = 1;
			key += 1;
			while (*key == ' ')
				key++;
		}
		if (list) {
			if (in_rule) {
				if (!hook_set)
					return -EINVAL;
				err = finish_rule(p, &cur);
				if (err)
					return err;
			}
			memset(&cur, 0, sizeof(cur));
			in_rule = 1;
			in_selector = 0;
			hook_set = 0;
			if (!key[0])
				continue;
		} else if (!in_rule) {
			return -EINVAL;
		}

		colon = strchr(key, ':');
		if (!colon)
			return -EINVAL;
		*colon = '\0';
		val = colon + 1;
		trim_inplace(key);
		trim_inplace(val);
		unquote(val);

		if (in_selector && indent >= 4) {
			err = apply_selector(&cur, key, val);
			if (err)
				return err;
			continue;
		}
		in_selector = 0;
		err = apply_top(&cur, key, val, &in_selector, &hook_set);
		if (err)
			return err;
	}
	if (in_rule) {
		if (!hook_set)
			return -EINVAL;
		err = finish_rule(p, &cur);
		if (err)
			return err;
	}
	if (p->nrules == 0)
		return -EINVAL;
	return 0;
}

int policy_parse_file(struct policy_set *p, const char *path)
{
	struct stat st;
	char *text = NULL;
	size_t got = 0;
	int fd;
	int err;

	if (!p || !path)
		return -EINVAL;
	fd = open(path, O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC);
	if (fd < 0)
		return -errno;
	if (fstat(fd, &st) != 0) {
		err = -errno;
		close(fd);
		return err;
	}
	if (!S_ISREG(st.st_mode)) {
		close(fd);
		return -EINVAL;
	}
	if (st.st_size < 0 || (unsigned long long)st.st_size > EG_POLICY_FILE_MAX) {
		close(fd);
		return -EFBIG;
	}
	text = malloc((size_t)st.st_size + 1);
	if (!text) {
		close(fd);
		return -ENOMEM;
	}
	while (got < (size_t)st.st_size) {
		ssize_t n = read(fd, text + got, (size_t)st.st_size - got);

		if (n < 0) {
			if (errno == EINTR)
				continue;
			err = -errno;
			free(text);
			close(fd);
			return err;
		}
		if (n == 0)
			break;
		got += (size_t)n;
	}
	close(fd);
	if (got != (size_t)st.st_size) {
		free(text);
		return -EIO;
	}
	if (text_has_nul(text, got)) {
		free(text);
		return -EINVAL;
	}
	text[got] = '\0';
	err = policy_parse_buffer(p, text);
	free(text);
	return err;
}

static int add_rule_ino(struct eg_policy_rule *r, __u32 dev, __u64 ino)
{
	unsigned i;

	if (!r || !dev || !ino)
		return -EINVAL;
	for (i = 0; i < r->nino && i < EG_POLICY_INOS; i++) {
		if (r->inos[i].dev == dev && r->inos[i].ino == ino)
			return 0;
	}
	if (r->nino >= EG_POLICY_INOS)
		return -ENOSPC;
	r->inos[r->nino].dev = dev;
	r->inos[r->nino].ino = ino;
	r->nino++;
	return 0;
}

static int bind_path_ino(struct eg_policy_rule *r, const char *path,
			 const char *mountinfo)
{
	char upper[EG_POLICY_PATH];
	__u32 dev = 0;
	__u64 ino = 0;
	int added = 0;

	if (scope_stat_ino(path, &dev, &ino) == 0 &&
	    add_rule_ino(r, dev, ino) == 0)
		added++;
	if (mountinfo &&
	    eg_overlay_upper_for(mountinfo, path, upper, sizeof(upper)) == 0 &&
	    scope_stat_ino(upper, &dev, &ino) == 0 &&
	    add_rule_ino(r, dev, ino) == 0)
		added++;
	return added;
}

int policy_bind_inos(struct policy_set *p)
{
	FILE *fp;
	char line[1024];
	char *text = NULL;
	size_t text_len = 0, text_cap = 0;
	unsigned i;
	int added = 0;

	if (!p)
		return -EINVAL;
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
	for (i = 0; i < p->nrules; i++) {
		struct eg_policy_rule *r = &p->rules[i];

		if (!r->has_path)
			continue;
		added += bind_path_ino(r, r->path, text);
	}
	if (text) {
		const char *linep = text;

		while (*linep) {
			const char *nl = strchr(linep, '\n');
			char row[1024];
			size_t len = nl ? (size_t)(nl - linep) : strlen(linep);
			char *save = NULL;
			char *tok, *mnt = NULL;
			int field = 0;
			char mnt_path[EG_POLICY_PATH];
			__u32 dev = 0;
			__u64 ino = 0;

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
			if (!mnt ||
			    eg_unescape_octal(mnt, NULL, mnt_path,
					      sizeof(mnt_path)) != 0)
				continue;
			if (strcmp(mnt_path, "/") == 0)
				continue;
			if (scope_stat_ino(mnt_path, &dev, &ino) != 0)
				continue;
			for (i = 0; i < p->nrules; i++) {
				struct eg_policy_rule *r = &p->rules[i];

				if (!r->has_path)
					continue;
				if (!eg_dir_prefix(r->path, mnt_path))
					continue;
				if (add_rule_ino(r, dev, ino) == 0)
					added++;
			}
		}
	}
	free(text);
	return added;
}

static int binary_matches(const struct eg_policy_rule *r, const char *binary)
{
	if (!r->has_binary)
		return 1;
	if (!binary || !binary[0])
		return 0;
	if (r->binary_prefix)
		return eg_dir_prefix(r->binary, binary);
	return strcmp(r->binary, binary) == 0;
}

static const char *cgroup_body(const char *path)
{
	if (!path)
		return "";
	if (strncmp(path, "0::", 3) == 0)
		path += 3;
	if (strncmp(path, "/sys/fs/cgroup", 14) == 0 &&
	    (path[14] == '/' || path[14] == '\0'))
		path += 14;
	if (path[0] == '\0')
		return "/";
	return path;
}

/* Whole-component prefix: /user.slice matches /user.slice/foo, not /user.slice2.
 * A relative selector that ends in '-' matches the start of one component,
 * so libpod- matches libpod-<id>.scope and not notlibpod-.
 */
static int cgroup_path_prefix(const char *rule, const char *event)
{
	const char *rbody;
	const char *ebody;
	size_t n;
	int component_prefix;

	if (!rule || !event || !rule[0] || !event[0])
		return 0;
	rbody = cgroup_body(rule);
	ebody = cgroup_body(event);
	if (strcmp(rbody, ebody) == 0)
		return 1;
	n = strlen(rbody);
	if (n == 0)
		return 0;
	component_prefix = rbody[n - 1] == '-';
	if (rbody[0] == '/') {
		if (strncmp(ebody, rbody, n) != 0)
			return 0;
		return ebody[n] == '\0' || ebody[n] == '/';
	}
	/* Relative selector: match a whole path suffix or interior components. */
	if (strcmp(ebody, rbody) == 0)
		return 1;
	if (strncmp(ebody, rbody, n) == 0 && (ebody[n] == '/' || ebody[n] == '\0'))
		return 1;
	{
		const char *p = ebody;

		while ((p = strstr(p, rbody)) != NULL) {
			int left_ok = (p == ebody) || p[-1] == '/';
			int right_ok = p[n] == '\0' || p[n] == '/';

			if (left_ok && (right_ok || component_prefix))
				return 1;
			p++;
		}
	}
	return 0;
}

int policy_cgroup_path_match(const char *rule, const char *event)
{
	return cgroup_path_prefix(rule, event);
}

static int cgroup_matches(const struct eg_policy_rule *r,
			  const struct policy_event *ev)
{
	__u64 id = 0;

	if (!r->has_cgroup)
		return 1;
	if (r->cgroup_id && ev->have_cgroup && ev->cgroup_id == r->cgroup_id)
		return 1;
	if (ev->cgroup_path && ev->cgroup_path[0] && r->cgroup[0] &&
	    cgroup_path_prefix(r->cgroup, ev->cgroup_path))
		return 1;
	if (ev->have_cgroup && parse_u64(r->cgroup, &id) == 0 && id &&
	    ev->cgroup_id == id)
		return 1;
	return 0;
}

static int path_inode_matches(const struct eg_policy_rule *r,
			     const struct policy_event *ev)
{
	unsigned i, j;

	if (!r->nino)
		return 0;
	if (ev->anc && ev->nanc) {
		for (i = 0; i < ev->nanc; i++) {
			for (j = 0; j < r->nino; j++) {
				if (ev->anc[i].dev == r->inos[j].dev &&
				    ev->anc[i].ino == r->inos[j].ino)
					return 1;
			}
		}
	}
	if (ev->have_ino) {
		for (j = 0; j < r->nino; j++) {
			if (ev->dev == r->inos[j].dev &&
			    ev->ino == r->inos[j].ino)
				return 1;
		}
	}
	return 0;
}

static int path_matches(const struct eg_policy_rule *r,
			const struct policy_event *ev)
{
	if (!r->has_path)
		return 1;
	/* Last inode cannot prove ignore/nofreeze covers every file in a
	 * mixed window, or when the unique-inode map was full. deny, freeze,
	 * log, and score still apply to that last path.
	 */
	if ((r->action == EG_ACT_IGNORE || r->action == EG_ACT_NOFREEZE) &&
	    ev->have_unique && (ev->unique_inodes > 1 || ev->unique_capped))
		return 0;
	/* Deny prefers host inode identity. A path string is the human
	 * selector; a hard link can sit outside that string. Unbound path
	 * deny fails open (does not match).
	 */
	if (r->action == EG_ACT_DENY)
		return path_inode_matches(r, ev);
	if (ev->path && ev->path[0] && eg_dir_prefix(r->path, ev->path))
		return 1;
	return path_inode_matches(r, ev);
}

static int rule_matches(const struct eg_policy_rule *r,
			const struct policy_event *ev)
{
	if (!r || !ev)
		return 0;
	if (r->hook != EG_HOOK_ANY && r->hook != ev->hook &&
	    !(ev->hook == EG_HOOK_REWRITE && r->hook == EG_HOOK_WRITE))
		return 0;
	if (r->has_uid && (!ev->have_uid || ev->uid != r->uid))
		return 0;
	if (r->has_tgid && ev->tgid != r->tgid)
		return 0;
	if (!binary_matches(r, ev->binary))
		return 0;
	if (!cgroup_matches(r, ev))
		return 0;
	if (r->has_container) {
		if (!ev->container_id || !ev->container_id[0])
			return 0;
		if (strcmp(r->container, ev->container_id) != 0)
			return 0;
	}
	if (!path_matches(r, ev))
		return 0;
	return 1;
}

int policy_match(const struct policy_set *p, const struct policy_event *ev,
		 int freeze_on, int deny_on, struct policy_match *out)
{
	unsigned i;

	if (!out)
		return -EINVAL;
	memset(out, 0, sizeof(*out));
	out->effective = EG_ACT_SCORE;
	if (!p || !ev || p->nrules == 0)
		return 0;
	for (i = 0; i < p->nrules; i++) {
		const struct eg_policy_rule *r = &p->rules[i];

		if (!rule_matches(r, ev))
			continue;
		out->matched = 1;
		out->index = i;
		out->action = r->action;
		out->effective = policy_effective_action(r->action, freeze_on,
							 deny_on);
		out->inert = (out->effective != r->action);
		out->name = r->name;
		return 1;
	}
	return 0;
}

int policy_ancestors_from_path(const char *path, struct eg_ino_key *anc,
			       __u32 *nanc, __u32 anc_max)
{
	char buf[EG_POLICY_PATH];
	__u32 n = 0;
	size_t len;

	if (!path || path[0] != '/' || !anc || !nanc || anc_max == 0)
		return -EINVAL;
	*nanc = 0;
	if (strlen(path) >= sizeof(buf))
		return -ENAMETOOLONG;
	snprintf(buf, sizeof(buf), "%s", path);
	len = strlen(buf);
	while (len > 1 && buf[len - 1] == '/')
		buf[--len] = '\0';
	while (n < anc_max) {
		__u32 dev = 0;
		__u64 ino = 0;
		char *slash;

		if (scope_stat_ino(buf, &dev, &ino) == 0) {
			anc[n].dev = dev;
			anc[n].ino = ino;
			anc[n]._pad = 0;
			n++;
		}
		if (strcmp(buf, "/") == 0)
			break;
		slash = strrchr(buf, '/');
		if (!slash)
			break;
		if (slash == buf)
			buf[1] = '\0';
		else
			*slash = '\0';
	}
	*nanc = n;
	return n ? 0 : -ENOENT;
}

int policy_resolve_fd_path(__u32 tgid, __u64 ino, __u32 dev, char *out,
			   size_t out_sz)
{
	char dirpath[64];
	DIR *dir;
	struct dirent *de;

	if (!out || out_sz == 0 || tgid == 0 || ino == 0)
		return -EINVAL;
	out[0] = '\0';
	snprintf(dirpath, sizeof(dirpath), "/proc/%u/fd", tgid);
	dir = opendir(dirpath);
	if (!dir)
		return -errno;
	while ((de = readdir(dir)) != NULL) {
		char fdpath[320];
		char target[EG_POLICY_PATH];
		struct stat st;
		ssize_t n;
		size_t L;

		if (de->d_name[0] == '.')
			continue;
		if (snprintf(fdpath, sizeof(fdpath), "/proc/%u/fd/%s", tgid,
			     de->d_name) >= (int)sizeof(fdpath))
			continue;
		if (stat(fdpath, &st) != 0)
			continue;
		if ((__u64)st.st_ino != ino)
			continue;
		if (dev && eg_kdev((unsigned long long)st.st_dev) != dev)
			continue;
		n = readlink(fdpath, target, sizeof(target) - 1);
		/* n == sizeof-1 means the path was truncated or filled the
		 * buffer. Either way it is not a path we can trust.
		 */
		if (n <= 0 || (size_t)n >= sizeof(target) - 1)
			continue;
		target[n] = '\0';
		L = strlen(target);
		if (L > 10 && strcmp(target + L - 10, " (deleted)") == 0)
			target[L - 10] = '\0';
		if (target[0] != '/')
			continue;
		snprintf(out, out_sz, "%s", target);
		closedir(dir);
		return 0;
	}
	closedir(dir);
	return -ENOENT;
}

int policy_format_rule(const struct eg_policy_rule *r, char *out, size_t out_sz)
{
	char uidbuf[16];
	char tgidbuf[16];
	int n;

	if (!r || !out || out_sz == 0)
		return -EINVAL;
	if (r->has_uid)
		snprintf(uidbuf, sizeof(uidbuf), "%u", r->uid);
	else
		snprintf(uidbuf, sizeof(uidbuf), "-");
	if (r->has_tgid)
		snprintf(tgidbuf, sizeof(tgidbuf), "%u", r->tgid);
	else
		snprintf(tgidbuf, sizeof(tgidbuf), "-");
	n = snprintf(out, out_sz,
		     "name=%s hook=%s action=%s path=%s binary=%s cgroup=%s uid=%s tgid=%s container=%s inos=%u\n",
		     r->name, policy_hook_name(r->hook),
		     policy_action_name(r->action),
		     r->has_path ? r->path : "-",
		     r->has_binary ? r->binary : "-",
		     r->has_cgroup ? r->cgroup : "-", uidbuf, tgidbuf,
		     r->has_container ? r->container : "-", r->nino);
	if (n < 0 || (size_t)n >= out_sz)
		return -ENOSPC;
	return n;
}

int policy_list(const struct policy_set *p, char *out, size_t out_sz)
{
	unsigned i;
	size_t o = 0;

	if (!p || !out || out_sz == 0)
		return -EINVAL;
	out[0] = '\0';
	for (i = 0; i < p->nrules; i++) {
		int n = policy_format_rule(&p->rules[i], out + o, out_sz - o);

		if (n < 0)
			return n;
		o += (size_t)n;
	}
	return (int)p->nrules;
}

/* Observe actions only. Do not add deny or freeze to these presets.
 * hook: any so a service rename (WAL) and a scratch unlink are covered.
 * Magic flips are scored with the write window, which hook any includes.
 * Scratch and motd path rules are path-only so a canary there still trips.
 * Service ignores also name the service binary, so a different writer scores.
 * Container rules add a cgroup scope prefix; the host rule has none.
 */
static const char area_scratch_yaml[] =
	"- name: scratch-tmp\n"
	"  hook: any\n"
	"  selector:\n"
	"    path: /tmp\n"
	"  action: ignore\n"
	"\n"
	"- name: scratch-vartmp\n"
	"  hook: any\n"
	"  selector:\n"
	"    path: /var/tmp\n"
	"  action: ignore\n"
	"\n"
	"- name: scratch-run\n"
	"  hook: any\n"
	"  selector:\n"
	"    path: /run\n"
	"  action: ignore\n"
	"\n"
	"- name: scratch-shm\n"
	"  hook: any\n"
	"  selector:\n"
	"    path: /dev/shm\n"
	"  action: ignore\n"
	"\n"
	"- name: scratch-cache\n"
	"  hook: any\n"
	"  selector:\n"
	"    path: /var/cache\n"
	"  action: ignore\n"
	"\n"
	"- name: scratch-log\n"
	"  hook: any\n"
	"  selector:\n"
	"    path: /var/log\n"
	"  action: ignore\n";

static const char area_service_yaml[] =
	"- name: service-postgres-libpod\n"
	"  hook: any\n"
	"  selector:\n"
	"    path: /var/lib/postgresql\n"
	"    binary: /usr/lib/postgresql/\n"
	"    cgroup: libpod-\n"
	"  action: ignore\n"
	"\n"
	"- name: service-postgres-docker\n"
	"  hook: any\n"
	"  selector:\n"
	"    path: /var/lib/postgresql\n"
	"    binary: /usr/lib/postgresql/\n"
	"    cgroup: docker-\n"
	"  action: ignore\n"
	"\n"
	"- name: service-postgres-cri-containerd\n"
	"  hook: any\n"
	"  selector:\n"
	"    path: /var/lib/postgresql\n"
	"    binary: /usr/lib/postgresql/\n"
	"    cgroup: cri-containerd-\n"
	"  action: ignore\n"
	"\n"
	"- name: service-postgres-containerd\n"
	"  hook: any\n"
	"  selector:\n"
	"    path: /var/lib/postgresql\n"
	"    binary: /usr/lib/postgresql/\n"
	"    cgroup: containerd-\n"
	"  action: ignore\n"
	"\n"
	"- name: service-postgres-crio\n"
	"  hook: any\n"
	"  selector:\n"
	"    path: /var/lib/postgresql\n"
	"    binary: /usr/lib/postgresql/\n"
	"    cgroup: crio-\n"
	"  action: ignore\n"
	"\n"
	"- name: service-postgres\n"
	"  hook: any\n"
	"  selector:\n"
	"    path: /var/lib/postgresql\n"
	"    binary: /usr/lib/postgresql/\n"
	"  action: ignore\n"
	"\n"
	"- name: service-postgres-bin\n"
	"  hook: any\n"
	"  selector:\n"
	"    path: /var/lib/postgresql\n"
	"    binary: /usr/bin/postgres\n"
	"  action: ignore\n"
	"\n"
	"- name: service-postgres-local\n"
	"  hook: any\n"
	"  selector:\n"
	"    path: /var/lib/postgresql\n"
	"    binary: /usr/local/bin/postgres\n"
	"  action: ignore\n"
	"\n"
	"- name: service-postgres-pgsql\n"
	"  hook: any\n"
	"  selector:\n"
	"    path: /var/lib/pgsql\n"
	"    binary: /usr/bin/postgres\n"
	"  action: ignore\n"
	"\n"
	"- name: service-mysql\n"
	"  hook: any\n"
	"  selector:\n"
	"    path: /var/lib/mysql\n"
	"    binary: /usr/sbin/mysqld\n"
	"  action: ignore\n"
	"\n"
	"- name: service-mariadb\n"
	"  hook: any\n"
	"  selector:\n"
	"    path: /var/lib/mysql\n"
	"    binary: /usr/sbin/mariadbd\n"
	"  action: ignore\n"
	"\n"
	"- name: service-redis\n"
	"  hook: any\n"
	"  selector:\n"
	"    path: /var/lib/redis\n"
	"    binary: /usr/bin/redis-server\n"
	"  action: ignore\n";

static const char area_etc_yaml[] =
	"- name: etc-motd\n"
	"  hook: any\n"
	"  selector:\n"
	"    path: /etc/update-motd.d\n"
	"  action: ignore\n"
	"\n"
	"- name: etc-motd-exe\n"
	"  hook: any\n"
	"  selector:\n"
	"    binary: /etc/update-motd.d/\n"
	"  action: ignore\n"
	"\n"
	"- name: etc-apt\n"
	"  hook: any\n"
	"  selector:\n"
	"    path: /etc\n"
	"    binary: /usr/bin/apt\n"
	"  action: ignore\n"
	"\n"
	"- name: etc-apt-get\n"
	"  hook: any\n"
	"  selector:\n"
	"    path: /etc\n"
	"    binary: /usr/bin/apt-get\n"
	"  action: ignore\n"
	"\n"
	"- name: etc-dpkg\n"
	"  hook: any\n"
	"  selector:\n"
	"    path: /etc\n"
	"    binary: /usr/bin/dpkg\n"
	"  action: ignore\n"
	"\n"
	"- name: etc-watch\n"
	"  hook: any\n"
	"  selector:\n"
	"    path: /etc\n"
	"  action: score\n";

static const char area_documents_yaml[] =
	"- name: documents-home\n"
	"  hook: any\n"
	"  selector:\n"
	"    path: /home\n"
	"  action: score\n"
	"\n"
	"- name: documents-root\n"
	"  hook: any\n"
	"  selector:\n"
	"    path: /root\n"
	"  action: score\n";

static const char *const area_yaml[EG_AREA_COUNT] = {
	[EG_AREA_SCRATCH] = area_scratch_yaml,
	[EG_AREA_SERVICE] = area_service_yaml,
	[EG_AREA_ETC] = area_etc_yaml,
	[EG_AREA_DOCUMENTS] = area_documents_yaml,
};

int policy_area_id(const char *name)
{
	if (!name || !name[0])
		return -1;
	if (strcmp(name, "scratch") == 0)
		return EG_AREA_SCRATCH;
	if (strcmp(name, "service-data") == 0 || strcmp(name, "service") == 0)
		return EG_AREA_SERVICE;
	if (strcmp(name, "etc") == 0 || strcmp(name, "/etc") == 0)
		return EG_AREA_ETC;
	if (strcmp(name, "documents") == 0 || strcmp(name, "home") == 0)
		return EG_AREA_DOCUMENTS;
	return -1;
}

const char *policy_area_name(int id)
{
	switch (id) {
	case EG_AREA_SCRATCH:
		return "scratch";
	case EG_AREA_SERVICE:
		return "service-data";
	case EG_AREA_ETC:
		return "etc";
	case EG_AREA_DOCUMENTS:
		return "documents";
	default:
		return NULL;
	}
}

int policy_compile_areas(struct policy_set *p, const char *const *names,
			 unsigned n)
{
	unsigned mask = 0;
	unsigned i;
	int id;

	if (!p || (n && !names))
		return -EINVAL;
	for (i = 0; i < n; i++) {
		id = policy_area_id(names[i]);
		if (id < 0 || id >= EG_AREA_COUNT)
			return -EINVAL;
		if (mask & (1u << id))
			return -EEXIST;
		mask |= 1u << id;
	}
	for (id = 0; id < EG_AREA_COUNT; id++) {
		int err;

		if (!(mask & (1u << id)))
			continue;
		err = policy_parse_buffer(p, area_yaml[id]);
		if (err)
			return err;
	}
	return 0;
}
