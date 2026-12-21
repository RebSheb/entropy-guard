/* SPDX-License-Identifier: Dual BSD/GPL
 *
 * Resolve a cgroup id to a container id, name, and image.
 * Docker, podman (rootful and rootless user@UID.service/libpod-*.scope),
 * and containerd. Results are cached by cgroup id.
 *
 * Copyright (c) 2026. All rights reserved. Personal project; not open source.
 */

#ifndef ENTROPY_GUARD_CONTAINER_H
#define ENTROPY_GUARD_CONTAINER_H

#include <ctype.h>
#include <pwd.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>

#include "cgroup_path.h"
#include "scope.h"

#define EG_CTR_CACHE 32
#define EG_CTR_ALLOW 16
#define EG_CTR_NAME 64
#define EG_CTR_IMAGE 128

struct eg_container {
	unsigned long long cgroup_id;
	char runtime[EG_CG_RT_LEN];
	char id[EG_CG_ID_LEN];
	char name[EG_CTR_NAME];
	char image[EG_CTR_IMAGE];
	char cgroup[EG_CG_PATH_LEN];
	unsigned in_use;
};

struct eg_container_cache {
	struct eg_container slot[EG_CTR_CACHE];
	unsigned clock;
};

struct eg_ctr_allow {
	char value[EG_CG_ID_LEN];
	unsigned char which; /* 1 id, 2 name, 3 image */
	unsigned char kind; /* EG_PROC_IGNORE or EG_PROC_NOFREEZE */
};

static inline void eg_container_cache_init(struct eg_container_cache *c)
{
	if (c)
		memset(c, 0, sizeof(*c));
}

/* Copy a JSON string after "key". Strips one leading slash (docker Name). */
static inline int eg_json_string(const char *json, const char *key, char *out,
				size_t out_sz)
{
	char pat[96];
	const char *p, *end;
	size_t n, klen;

	if (!out || out_sz == 0)
		return -1;
	out[0] = '\0';
	if (!json || !key || !key[0])
		return -1;
	klen = strlen(key);
	if (klen + 3 >= sizeof(pat))
		return -1;
	pat[0] = '"';
	memcpy(pat + 1, key, klen);
	pat[klen + 1] = '"';
	pat[klen + 2] = '\0';
	p = strstr(json, pat);
	if (!p)
		return -1;
	p += klen + 2;
	while (*p == ' ' || *p == '\t' || *p == '\n' || *p == '\r')
		p++;
	if (*p != ':')
		return -1;
	p++;
	while (*p == ' ' || *p == '\t' || *p == '\n' || *p == '\r')
		p++;
	if (*p != '"')
		return -1;
	p++;
	end = p;
	while (*end && *end != '"') {
		if (*end == '\\' && end[1])
			end += 2;
		else
			end++;
	}
	n = (size_t)(end - p);
	if (n >= out_sz)
		n = out_sz - 1;
	memcpy(out, p, n);
	out[n] = '\0';
	if (out[0] == '/')
		memmove(out, out + 1, strlen(out));
	return out[0] ? 0 : -1;
}

static inline void eg_meta_from_json(struct eg_container *c, const char *json)
{
	char tmp[EG_CTR_IMAGE];

	if (!c || !json)
		return;
	if (!c->name[0]) {
		if (eg_json_string(json, "io.kubernetes.cri.container-name", tmp,
				   sizeof(tmp)) == 0)
			snprintf(c->name, sizeof(c->name), "%s", tmp);
		else if (eg_json_string(json, "Name", tmp, sizeof(tmp)) == 0)
			snprintf(c->name, sizeof(c->name), "%s", tmp);
	}
	if (!c->image[0]) {
		if (eg_json_string(json, "io.kubernetes.cri.image-name", tmp,
				   sizeof(tmp)) == 0)
			snprintf(c->image, sizeof(c->image), "%s", tmp);
		else if (eg_json_string(json, "Image", tmp, sizeof(tmp)) == 0)
			snprintf(c->image, sizeof(c->image), "%s", tmp);
	}
}

/* postgres, postgres:16, docker.io/library/postgres:16. Not "notpostgres". */
static inline int eg_image_has_name(const char *image, const char *want)
{
	size_t n;
	const char *p;

	if (!image || !want || !want[0])
		return 0;
	n = strlen(want);
	p = image;
	while (*p) {
		if ((p == image || p[-1] == '/') && strncmp(p, want, n) == 0) {
			char next = p[n];

			if (next == '\0' || next == ':' || next == '@' || next == '/')
				return 1;
		}
		p++;
	}
	return 0;
}

static inline int eg_ctr_allow_add(struct eg_ctr_allow *rules, int *n, int max,
				  const char *spec)
{
	const char *eq, *colon;
	char field[16];
	unsigned char which, kind;
	size_t flen, vlen;

	if (!rules || !n || !spec)
		return -1;
	eq = strchr(spec, '=');
	colon = strrchr(spec, ':');
	if (!eq || !colon || colon < eq)
		return -1;
	flen = (size_t)(eq - spec);
	if (flen == 0 || flen >= sizeof(field))
		return -1;
	memcpy(field, spec, flen);
	field[flen] = '\0';
	if (strcmp(field, "id") == 0)
		which = 1;
	else if (strcmp(field, "name") == 0)
		which = 2;
	else if (strcmp(field, "image") == 0)
		which = 3;
	else
		return -1;
	if (strcmp(colon + 1, "ignore") == 0)
		kind = EG_PROC_IGNORE;
	else if (strcmp(colon + 1, "nofreeze") == 0)
		kind = EG_PROC_NOFREEZE;
	else
		return -1;
	/* name and image are spoofable; ignore is id-only. */
	if (kind == EG_PROC_IGNORE && which != 1)
		return -1;
	vlen = (size_t)(colon - (eq + 1));
	if (vlen == 0 || vlen >= EG_CG_ID_LEN)
		return -1;
	if (*n >= max)
		return -1;
	memset(&rules[*n], 0, sizeof(rules[*n]));
	memcpy(rules[*n].value, eq + 1, vlen);
	rules[*n].which = which;
	rules[*n].kind = kind;
	(*n)++;
	return 0;
}

static inline unsigned char eg_ctr_allow_kind(const struct eg_ctr_allow *rules, int n,
					     const struct eg_container *c)
{
	int i;
	unsigned char kind = EG_PROC_TRACK;

	if (!rules || !c)
		return EG_PROC_TRACK;
	for (i = 0; i < n; i++) {
		int match = 0;

		if (rules[i].which == 1 && c->id[0] &&
		    strcmp(c->id, rules[i].value) == 0)
			match = 1;
		else if (rules[i].which == 2 && c->name[0] &&
			 strcmp(c->name, rules[i].value) == 0)
			match = 1;
		else if (rules[i].which == 3 &&
			 eg_image_has_name(c->image, rules[i].value))
			match = 1;
		if (!match)
			continue;
		if (rules[i].kind == EG_PROC_IGNORE)
			return EG_PROC_IGNORE;
		kind = EG_PROC_NOFREEZE;
	}
	return kind;
}

/* 0 when an allow-container rule matches. Ignore wins over nofreeze.
 * name is id=, name=, or image= plus the selector value.
 */
static inline int eg_ctr_allow_label(const struct eg_ctr_allow *rules, int n,
				     const struct eg_container *c, char *via,
				     size_t via_sz, char *name, size_t name_sz,
				     char *action, size_t action_sz)
{
	int i;
	int nofreeze = -1;

	if (via && via_sz)
		via[0] = '\0';
	if (name && name_sz)
		name[0] = '\0';
	if (action && action_sz)
		action[0] = '\0';
	if (!rules || !c || n <= 0)
		return -1;
	for (i = 0; i < n; i++) {
		int match = 0;
		const char *field = "id";

		if (rules[i].which == 1 && c->id[0] &&
		    strcmp(c->id, rules[i].value) == 0)
			match = 1;
		else if (rules[i].which == 2 && c->name[0] &&
			 strcmp(c->name, rules[i].value) == 0) {
			match = 1;
			field = "name";
		} else if (rules[i].which == 3 &&
			   eg_image_has_name(c->image, rules[i].value)) {
			match = 1;
			field = "image";
		}
		if (!match)
			continue;
		if (rules[i].kind == EG_PROC_IGNORE) {
			if (via && via_sz)
				snprintf(via, via_sz, "allow-container");
			if (name && name_sz)
				snprintf(name, name_sz, "%s=%s", field,
					 rules[i].value);
			if (action && action_sz)
				snprintf(action, action_sz, "ignore");
			return 0;
		}
		if (nofreeze < 0)
			nofreeze = i;
	}
	if (nofreeze < 0)
		return -1;
	{
		const char *field = "id";

		if (rules[nofreeze].which == 2)
			field = "name";
		else if (rules[nofreeze].which == 3)
			field = "image";
		if (via && via_sz)
			snprintf(via, via_sz, "allow-container");
		if (name && name_sz)
			snprintf(name, name_sz, "%s=%s", field,
				 rules[nofreeze].value);
		if (action && action_sz)
			snprintf(action, action_sz, "nofreeze");
	}
	return 0;
}

static inline int eg_read_cap(const char *path, char *buf, size_t sz)
{
	FILE *fp;
	size_t n;

	if (!path || !buf || sz < 2)
		return -1;
	fp = fopen(path, "re");
	if (!fp)
		return -1;
	n = fread(buf, 1, sz - 1, fp);
	fclose(fp);
	buf[n] = '\0';
	return n ? 0 : -1;
}

static inline void eg_try_meta_file(struct eg_container *c, const char *path)
{
	char *buf;
	size_t sz = 65536;

	if (!c || !path || (c->name[0] && c->image[0]))
		return;
	buf = malloc(sz);
	if (!buf)
		return;
	if (eg_read_cap(path, buf, sz) == 0)
		eg_meta_from_json(c, buf);
	free(buf);
}

static inline void eg_container_load_meta(struct eg_container *c)
{
	char path[512];
	unsigned uid = 0;
	struct passwd *pw;

	if (!c || !c->id[0])
		return;
	snprintf(path, sizeof(path),
		 "/var/lib/docker/containers/%s/config.v2.json", c->id);
	eg_try_meta_file(c, path);
	snprintf(path, sizeof(path),
		 "/var/lib/containers/storage/overlay-containers/%s/userdata/config.json",
		 c->id);
	eg_try_meta_file(c, path);
	if (eg_cgroup_host_uid(c->cgroup, &uid) == 0) {
		pw = getpwuid((uid_t)uid);
		if (pw && pw->pw_dir && pw->pw_dir[0]) {
			snprintf(path, sizeof(path),
				 "%s/.local/share/containers/storage/overlay-containers/%s/userdata/config.json",
				 pw->pw_dir, c->id);
			eg_try_meta_file(c, path);
		}
	}
}

static inline int eg_proc_cgroup(unsigned tgid, char *out, size_t out_sz)
{
	char path[64];
	FILE *fp;
	char line[512];

	if (!out || out_sz == 0 || tgid == 0)
		return -1;
	out[0] = '\0';
	snprintf(path, sizeof(path), "/proc/%u/cgroup", tgid);
	fp = fopen(path, "re");
	if (!fp)
		return -1;
	while (fgets(line, sizeof(line), fp)) {
		char *nl = strchr(line, '\n');
		const char *body;

		if (nl)
			*nl = '\0';
		if (strncmp(line, "0::", 3) == 0) {
			body = line;
			snprintf(out, out_sz, "%s", body);
			fclose(fp);
			return 0;
		}
	}
	fclose(fp);
	return -1;
}

static inline struct eg_container *eg_container_resolve(struct eg_container_cache *cache,
						       unsigned long long cgid,
						       unsigned tgid)
{
	char raw[512];
	struct eg_cg_info info;
	struct eg_container *slot;
	unsigned i, victim = 0;

	if (!cache)
		return NULL;
	if (cgid) {
		for (i = 0; i < EG_CTR_CACHE; i++) {
			if (cache->slot[i].in_use && cache->slot[i].cgroup_id == cgid)
				return &cache->slot[i];
		}
	}
	if (eg_proc_cgroup(tgid, raw, sizeof(raw)) != 0 && !cgid)
		return NULL;
	eg_cgroup_parse(raw[0] ? raw : "", &info);
	if (!info.container)
		return NULL;
	for (i = 0; i < EG_CTR_CACHE; i++) {
		if (!cache->slot[i].in_use) {
			victim = i;
			break;
		}
	}
	if (i == EG_CTR_CACHE) {
		victim = cache->clock % EG_CTR_CACHE;
		cache->clock++;
	}
	slot = &cache->slot[victim];
	memset(slot, 0, sizeof(*slot));
	slot->in_use = 1;
	slot->cgroup_id = cgid;
	snprintf(slot->runtime, sizeof(slot->runtime), "%s", info.runtime);
	snprintf(slot->id, sizeof(slot->id), "%s", info.id);
	snprintf(slot->cgroup, sizeof(slot->cgroup), "%s", info.path);
	eg_container_load_meta(slot);
	return slot;
}

#endif /* ENTROPY_GUARD_CONTAINER_H */
