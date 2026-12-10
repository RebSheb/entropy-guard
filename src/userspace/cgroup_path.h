/* SPDX-License-Identifier: Dual BSD/GPL
 *
 * cgroup v2 path parsing for container identity and freeze refusal.
 * Pure string work; no BPF.
 *
 * Copyright (c) 2026. All rights reserved. Personal project; not open source.
 */

#ifndef ENTROPY_GUARD_CGROUP_PATH_H
#define ENTROPY_GUARD_CGROUP_PATH_H

#include <ctype.h>
#include <stdio.h>
#include <string.h>

#define EG_CG_PATH_LEN 256
#define EG_CG_ID_LEN 68
#define EG_CG_RT_LEN 16

struct eg_cg_info {
	char path[EG_CG_PATH_LEN]; /* relative to the cgroup mount, leading / */
	char runtime[EG_CG_RT_LEN]; /* podman, docker, containerd, crio, or empty */
	char id[EG_CG_ID_LEN];
	int container; /* 1 if the leaf is a container scope */
};

static inline int eg_hex_span(const char *s, const char *end)
{
	size_t n;

	if (!s || !end || end <= s)
		return 0;
	n = (size_t)(end - s);
	if (n < 12 || n > 64)
		return 0;
	for (; s < end; s++) {
		if (!isxdigit((unsigned char)*s))
			return 0;
	}
	return 1;
}

/* Strip a "0::" (or "N::") prefix and a /sys/fs/cgroup mount prefix. */
static inline const char *eg_cgroup_body(const char *path)
{
	const char *p;

	if (!path)
		return "";
	p = strstr(path, "::");
	if (p && (p == path || (p > path && p[-1] >= '0' && p[-1] <= '9')))
		path = p + 2;
	if (strncmp(path, "/sys/fs/cgroup", 14) == 0) {
		path += 14;
		if (path[0] == '/' || path[0] == '\0')
			;
		else
			path -= 14;
	}
	return path;
}

static inline void eg_copy_cap(char *dst, size_t dst_sz, const char *src, size_t n)
{
	if (!dst || dst_sz == 0)
		return;
	if (!src)
		src = "";
	if (n >= dst_sz)
		n = dst_sz - 1;
	memcpy(dst, src, n);
	dst[n] = '\0';
}

/* Leaf container scope: libpod-, docker-, containerd-, cri-containerd-, crio-. */
static inline int eg_container_leaf(const char *leaf, char *runtime, size_t rt_sz,
				   char *id, size_t id_sz)
{
	static const struct {
		const char *prefix;
		const char *runtime;
	} tab[] = {
		{ "libpod-", "podman" },
		{ "cri-containerd-", "containerd" },
		{ "containerd-", "containerd" },
		{ "docker-", "docker" },
		{ "crio-", "crio" },
	};
	unsigned i;
	size_t plen, len;
	const char *dot;

	if (runtime && rt_sz)
		runtime[0] = '\0';
	if (id && id_sz)
		id[0] = '\0';
	if (!leaf || !leaf[0])
		return 0;
	len = strlen(leaf);
	if (len < 8 || strcmp(leaf + len - 6, ".scope") != 0)
		return 0;
	dot = leaf + len - 6;
	for (i = 0; i < sizeof(tab) / sizeof(tab[0]); i++) {
		plen = strlen(tab[i].prefix);
		if (strncmp(leaf, tab[i].prefix, plen) != 0)
			continue;
		if (!eg_hex_span(leaf + plen, dot))
			return 0;
		if (runtime && rt_sz)
			eg_copy_cap(runtime, rt_sz, tab[i].runtime, strlen(tab[i].runtime));
		if (id && id_sz)
			eg_copy_cap(id, id_sz, leaf + plen, (size_t)(dot - (leaf + plen)));
		return 1;
	}
	return 0;
}

static inline int eg_has_component(const char *path, const char *name)
{
	size_t n;
	const char *p;

	if (!path || !name || !name[0])
		return 0;
	n = strlen(name);
	p = path;
	while ((p = strstr(p, name)) != NULL) {
		int left = (p == path) || p[-1] == '/';
		char after = p[n];

		if (left && (after == '/' || after == '\0'))
			return 1;
		p += n;
	}
	return 0;
}

/* cgroupfs leaves are a bare 64-hex id under docker/, kubepods/, or crio/. */
static inline int eg_cgroupfs_leaf(const char *path, const char *leaf,
				  char *runtime, size_t rt_sz, char *id, size_t id_sz)
{
	const char *rt = NULL;

	if (!leaf || strlen(leaf) != 64 || !eg_hex_span(leaf, leaf + 64))
		return 0;
	if (eg_has_component(path, "docker"))
		rt = "docker";
	else if (eg_has_component(path, "kubepods"))
		rt = "containerd";
	else if (eg_has_component(path, "crio"))
		rt = "crio";
	else
		return 0;
	if (runtime && rt_sz)
		eg_copy_cap(runtime, rt_sz, rt, strlen(rt));
	if (id && id_sz)
		eg_copy_cap(id, id_sz, leaf, 64);
	return 1;
}

/*
 * Walk from the leaf toward the root. Podman (and docker/cri-o) often nest a
 * `container` child under `libpod-<id>.scope`; k8s pods nest the container
 * scope under a pod slice. The matching ancestor is the freeze target.
 * 0 when a container id was found. The path is still filled otherwise.
 */
static inline int eg_cgroup_parse(const char *raw, struct eg_cg_info *out)
{
	const char *body;
	char orig[EG_CG_PATH_LEN];
	char work[EG_CG_PATH_LEN];
	size_t n;

	if (!out)
		return -1;
	memset(out, 0, sizeof(*out));
	body = eg_cgroup_body(raw);
	while (*body == '/')
		body++;
	if (!*body || strcmp(body, ".") == 0) {
		snprintf(out->path, sizeof(out->path), "/");
		return -1;
	}
	n = strlen(body);
	while (n && body[n - 1] == '/')
		n--;
	if (n >= sizeof(work))
		n = sizeof(work) - 1;
	memcpy(work, body, n);
	work[n] = '\0';
	snprintf(orig, sizeof(orig), "/%s", work);
	snprintf(out->path, sizeof(out->path), "%s", orig);

	while (work[0]) {
		const char *comp = strrchr(work, '/');

		comp = comp ? comp + 1 : work;
		if (comp[0]) {
			char runtime[EG_CG_RT_LEN];
			char id[EG_CG_ID_LEN];

			runtime[0] = '\0';
			id[0] = '\0';
			if (eg_container_leaf(comp, runtime, sizeof(runtime), id,
					     sizeof(id)) ||
			    eg_cgroupfs_leaf(orig, comp, runtime, sizeof(runtime),
					     id, sizeof(id))) {
				char scope[EG_CG_PATH_LEN];

				snprintf(scope, sizeof(scope), "/%s", work);
				snprintf(out->path, sizeof(out->path), "%s", scope);
				snprintf(out->runtime, sizeof(out->runtime), "%s",
					 runtime);
				snprintf(out->id, sizeof(out->id), "%s", id);
				out->container = 1;
				return 0;
			}
		}
		{
			char *slash = strrchr(work, '/');

			if (!slash)
				break;
			*slash = '\0';
		}
	}
	return -1;
}

/* Host uid from a rootless user-UID.slice or user@UID.service component. */
static inline int eg_cgroup_host_uid(const char *path, unsigned *uid)
{
	const char *p;

	if (!path || !uid)
		return -1;
	p = path;
	while ((p = strstr(p, "user")) != NULL) {
		const char *n;
		unsigned v = 0;

		if (p > path && p[-1] != '/') {
			p += 4;
			continue;
		}
		if (strncmp(p, "user-", 5) == 0)
			n = p + 5;
		else if (strncmp(p, "user@", 5) == 0)
			n = p + 5;
		else {
			p += 4;
			continue;
		}
		if (*n < '0' || *n > '9') {
			p += 5;
			continue;
		}
		while (*n >= '0' && *n <= '9') {
			v = v * 10u + (unsigned)(*n - '0');
			n++;
		}
		if (strncmp(p, "user-", 5) == 0 && strncmp(n, ".slice", 6) == 0) {
			*uid = v;
			return 0;
		}
		if (strncmp(p, "user@", 5) == 0 && strncmp(n, ".service", 8) == 0) {
			*uid = v;
			return 0;
		}
		p += 5;
	}
	return -1;
}

/*
 * Refuse freezing this cgroup. Allowed only when the leaf is the container's
 * own scope (libpod-, docker-, containerd-, crio-). Root, user@.service,
 * session-*.scope, and system slices (system.slice, user.slice, init.scope,
 * machine.slice, user-UID.slice) are refused, including when they are the
 * target rather than an ancestor of a container scope.
 */
static inline int eg_cgroup_freeze_refused(const char *path)
{
	struct eg_cg_info info;

	if (!path || !path[0])
		return 1;
	if (eg_cgroup_parse(path, &info) != 0 || !info.container)
		return 1;
	return 0;
}

#endif /* ENTROPY_GUARD_CGROUP_PATH_H */
