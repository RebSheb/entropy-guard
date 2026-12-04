/* SPDX-License-Identifier: Dual BSD/GPL
 *
 * Map an init-namespace uid through /proc/<pid>/uid_map text.
 *
 * Copyright (c) 2026. All rights reserved. Personal project; not open source.
 */

#ifndef ENTROPY_GUARD_UIDNS_H
#define ENTROPY_GUARD_UIDNS_H

#include <stdio.h>
#include <string.h>

static inline int eg_uid_map_of_tgid(unsigned tgid, unsigned host_uid,
				    unsigned *uid_ns, int *in_userns);

/* Init user namespace publishes one identity extent. */
#define EG_UID_MAP_IDENTITY 4294967295u

/*
 * text is the body of uid_map. host_uid is bpf_get_current_uid_gid (init ns).
 * On success uid_ns is the uid in that namespace and in_userns is 0 only for
 * the identity map. Returns 0, or -1 if text is empty.
 */
static inline int eg_uid_map_resolve(const char *text, unsigned host_uid,
				    unsigned *uid_ns, int *in_userns)
{
	const char *p;
	int lines = 0;
	int identity = 0;
	int found = 0;
	unsigned ns_out = host_uid;

	if (uid_ns)
		*uid_ns = host_uid;
	if (in_userns)
		*in_userns = 0;
	if (!text || !text[0])
		return -1;
	p = text;
	while (*p) {
		unsigned ns = 0, host = 0, count = 0;
		int n = 0;

		while (*p == ' ' || *p == '\t' || *p == '\n')
			p++;
		if (!*p)
			break;
		if (sscanf(p, "%u %u %u%n", &ns, &host, &count, &n) < 3 || n <= 0)
			break;
		lines++;
		if (ns == 0 && host == 0 && count == EG_UID_MAP_IDENTITY)
			identity = 1;
		if (!found && count && host_uid >= host &&
		    (unsigned long long)host_uid < (unsigned long long)host + count) {
			ns_out = ns + (host_uid - host);
			found = 1;
		}
		p += n;
	}
	if (lines == 0)
		return -1;
	if (uid_ns)
		*uid_ns = found ? ns_out : host_uid;
	if (in_userns)
		*in_userns = !(lines == 1 && identity);
	return 0;
}

/* Read /proc/<tgid>/uid_map. Host uid is the init-namespace uid from BPF. */
static inline int eg_uid_map_of_tgid(unsigned tgid, unsigned host_uid,
				    unsigned *uid_ns, int *in_userns)
{
	char path[64];
	char text[512];
	FILE *fp;
	size_t n;

	if (uid_ns)
		*uid_ns = host_uid;
	if (in_userns)
		*in_userns = 0;
	if (tgid == 0)
		return -1;
	snprintf(path, sizeof(path), "/proc/%u/uid_map", tgid);
	fp = fopen(path, "re");
	if (!fp)
		return -1;
	n = fread(text, 1, sizeof(text) - 1, fp);
	fclose(fp);
	text[n] = '\0';
	return eg_uid_map_resolve(text, host_uid, uid_ns, in_userns);
}

#endif /* ENTROPY_GUARD_UIDNS_H */
