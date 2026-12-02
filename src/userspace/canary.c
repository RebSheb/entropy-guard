/* SPDX-License-Identifier: Dual BSD/GPL
 *
 * Create and watch decoy canary files. These are tripwires, not documents.
 *
 * Copyright (c) 2026. All rights reserved. Personal project; not open source.
 */

#define _GNU_SOURCE

#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/inotify.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

#include "canary.h"

void canary_set_init(struct canary_set *set)
{
	if (!set)
		return;
	memset(set, 0, sizeof(*set));
	set->inotify_fd = -1;
}

int canary_name_is_ours(const char *path)
{
	const char *base;

	if (!path)
		return 0;
	base = strrchr(path, '/');
	base = base ? base + 1 : path;
	if (base[0] == '.')
		base++;
	if (!strstr(base, CANARY_NAME_MARK))
		return 0;
	if (!strstr(base, CANARY_SUFFIX))
		return 0;
	return 1;
}

struct canary *canary_match_inode(struct canary_set *set, __u64 ino, __u32 dev,
				  __u32 tgid)
{
	unsigned i;

	if (!set || ino == 0)
		return NULL;
	for (i = 0; i < set->n; i++) {
		struct canary *c = &set->items[i];

		if (!c->live)
			continue;
		if (c->ino != ino)
			continue;
		if (c->dev != 0 && dev != 0 && c->dev != dev)
			continue;
		if (tgid)
			c->last_tgid = tgid;
		return c;
	}
	return NULL;
}

static __u64 timespec_ns(const struct timespec *ts)
{
	return (__u64)ts->tv_sec * 1000000000ULL + (__u64)ts->tv_nsec;
}

static int snapshot(struct canary *c)
{
	struct stat st;

	if (stat(c->path, &st) != 0)
		return -1;
	c->ino = st.st_ino;
	c->dev = (__u32)st.st_dev;
	c->size = (__u64)st.st_size;
	c->nlink = (__u32)st.st_nlink;
	c->mtime_ns = timespec_ns(&st.st_mtim);
	c->live = 1;
	return 0;
}

static int write_canary_file(const char *path)
{
	unsigned char rnd[16];
	char hex[33];
	int fd, i, n;
	FILE *ur;

	fd = open(path, O_CREAT | O_EXCL | O_WRONLY, 0666);
	if (fd < 0)
		return -1;
	memset(rnd, 0, sizeof(rnd));
	ur = fopen("/dev/urandom", "re");
	if (ur) {
		(void)fread(rnd, 1, sizeof(rnd), ur);
		fclose(ur);
	} else {
		for (i = 0; i < (int)sizeof(rnd); i++)
			rnd[i] = (__u8)(getpid() ^ (i * 17) ^ (int)time(NULL));
	}
	for (i = 0; i < (int)sizeof(rnd); i++)
		snprintf(hex + i * 2, 3, "%02x", rnd[i]);
	hex[32] = '\0';
	n = dprintf(fd,
		    "%s\n"
		    "entropy-guard decoy canary. Not a real document. Do not encrypt.\n"
		    "id=%s\n",
		    CANARY_MAGIC, hex);
	close(fd);
	return n > 0 ? 0 : -1;
}

static int ensure_inotify(struct canary_set *set)
{
	if (set->inotify_fd >= 0)
		return 0;
	set->inotify_fd = inotify_init1(IN_NONBLOCK | IN_CLOEXEC);
	if (set->inotify_fd < 0) {
		fprintf(stderr,
			"warning: inotify_init failed (%s); canary path watch uses stat only\n",
			strerror(errno));
		return -1;
	}
	return 0;
}

static void watch_one(struct canary_set *set, struct canary *c)
{
	if (set->inotify_fd < 0)
		return;
	c->wd = inotify_add_watch(set->inotify_fd, c->path,
				  IN_MODIFY | IN_ATTRIB | IN_DELETE_SELF |
					  IN_MOVE_SELF | IN_DONT_FOLLOW);
	if (c->wd < 0)
		c->wd = -1;
}

int canary_add_dir(struct canary_set *set, const char *dir, unsigned count)
{
	unsigned i;
	struct stat st;

	if (!set || !dir || !dir[0])
		return -1;
	if (count == 0)
		count = CANARY_DEFAULT_COUNT;
	if (stat(dir, &st) != 0 || !S_ISDIR(st.st_mode)) {
		fprintf(stderr, "canary-dir %s: not a directory (%s)\n", dir,
			strerror(errno));
		return -1;
	}
	(void)ensure_inotify(set);

	for (i = 0; i < count; i++) {
		struct canary *c;
		unsigned char rnd[8];
		char hex[17];
		FILE *ur;
		unsigned k;
		int tries;

		if (set->n >= CANARY_MAX) {
			fprintf(stderr, "canary table full (max %d)\n",
				CANARY_MAX);
			return -1;
		}
		memset(rnd, 0, sizeof(rnd));
		ur = fopen("/dev/urandom", "re");
		if (ur) {
			(void)fread(rnd, 1, sizeof(rnd), ur);
			fclose(ur);
		} else {
			for (k = 0; k < sizeof(rnd); k++)
				rnd[k] = (__u8)(getpid() + i + k);
		}
		for (k = 0; k < sizeof(rnd); k++)
			snprintf(hex + k * 2, 3, "%02x", rnd[k]);
		hex[16] = '\0';

		c = &set->items[set->n];
		memset(c, 0, sizeof(*c));
		c->wd = -1;
		tries = 0;
		do {
			snprintf(c->path, sizeof(c->path),
				 "%s/.%s-%s-DO-NOT-TOUCH%s", dir,
				 CANARY_NAME_MARK, hex, CANARY_SUFFIX);
			if (tries) {
				snprintf(c->path, sizeof(c->path),
					 "%s/.%s-%s-%u-DO-NOT-TOUCH%s", dir,
					 CANARY_NAME_MARK, hex, tries,
					 CANARY_SUFFIX);
			}
			if (write_canary_file(c->path) == 0)
				break;
			tries++;
		} while (tries < 8 && errno == EEXIST);
		if (tries >= 8) {
			fprintf(stderr, "failed to create canary in %s: %s\n",
				dir, strerror(errno));
			return -1;
		}
		if (!canary_name_is_ours(c->path)) {
			fprintf(stderr, "internal: canary name not distinctive: %s\n",
				c->path);
			unlink(c->path);
			return -1;
		}
		if (snapshot(c) != 0) {
			fprintf(stderr, "stat canary %s: %s\n", c->path,
				strerror(errno));
			unlink(c->path);
			return -1;
		}
		watch_one(set, c);
		fprintf(stderr, "entropy-guard canary: decoy %s (inode=%llu)\n",
			c->path, (unsigned long long)c->ino);
		set->n++;
	}
	return 0;
}

void canary_teardown(struct canary_set *set)
{
	unsigned i;

	if (!set)
		return;
	for (i = 0; i < set->n; i++) {
		if (set->inotify_fd >= 0 && set->items[i].wd >= 0)
			inotify_rm_watch(set->inotify_fd, set->items[i].wd);
		if (set->items[i].live && set->items[i].path[0])
			unlink(set->items[i].path);
		set->items[i].live = 0;
	}
	if (set->inotify_fd >= 0) {
		close(set->inotify_fd);
		set->inotify_fd = -1;
	}
	set->n = 0;
}

static struct canary *mark_tripped(struct canary *c, const char *why)
{
	if (!c || c->tripped)
		return NULL;
	c->tripped = 1;
	(void)why;
	return c;
}

static struct canary *check_stat(struct canary *c)
{
	struct stat st;

	if (!c->live || c->tripped)
		return NULL;
	if (stat(c->path, &st) != 0)
		return mark_tripped(c, "missing");
	if ((__u64)st.st_ino != c->ino)
		return mark_tripped(c, "inode");
	if ((__u32)st.st_nlink != c->nlink)
		return mark_tripped(c, "nlink");
	if ((__u64)st.st_size != c->size)
		return mark_tripped(c, "size");
	if (timespec_ns(&st.st_mtim) != c->mtime_ns)
		return mark_tripped(c, "mtime");
	return NULL;
}

struct canary *canary_poll_path(struct canary_set *set)
{
	unsigned i;
	struct canary *hit;

	if (!set)
		return NULL;

	if (set->inotify_fd >= 0) {
		char buf[4096];
		ssize_t n = read(set->inotify_fd, buf, sizeof(buf));

		if (n > 0) {
			char *p = buf;

			while (p < buf + n) {
				struct inotify_event *ev =
					(struct inotify_event *)p;
				for (i = 0; i < set->n; i++) {
					if (set->items[i].wd == ev->wd) {
						hit = mark_tripped(&set->items[i],
								   "inotify");
						if (hit)
							return hit;
					}
				}
				p += sizeof(*ev) + ev->len;
			}
		} else if (n < 0 && errno != EAGAIN && errno != EWOULDBLOCK) {
			/* keep going on stat */
		}
	}

	for (i = 0; i < set->n; i++) {
		hit = check_stat(&set->items[i]);
		if (hit)
			return hit;
	}
	return NULL;
}
