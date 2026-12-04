/* SPDX-License-Identifier: Dual BSD/GPL
 *
 * Create and watch decoy canary files. These are tripwires, not documents.
 *
 * Copyright (c) 2026. All rights reserved. Personal project; not open source.
 */

#define _GNU_SOURCE

#include <ctype.h>
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/fanotify.h>
#include <sys/inotify.h>
#include <sys/stat.h>
#include <sys/sysmacros.h>
#include <time.h>
#include <unistd.h>

#include "canary.h"

void canary_set_init(struct canary_set *set)
{
	if (!set)
		return;
	memset(set, 0, sizeof(*set));
	set->inotify_fd = -1;
	set->fan_fd = -1;
}

static __u32 pid_tgid(__u32 pid)
{
	char path[64], buf[256];
	FILE *fp;
	__u32 tgid = pid;

	if (!pid)
		return 0;
	snprintf(path, sizeof(path), "/proc/%u/status", pid);
	fp = fopen(path, "re");
	if (!fp)
		return pid;
	while (fgets(buf, sizeof(buf), fp)) {
		if (sscanf(buf, "Tgid: %u", &tgid) == 1)
			break;
	}
	fclose(fp);
	return tgid;
}

int canary_pid_is_self(const struct canary_set *set, __u32 pid)
{
	if (!set || !set->skip_tgid || !pid)
		return 0;
	if (pid == set->skip_tgid)
		return 1;
	return pid_tgid(pid) == set->skip_tgid;
}

__u32 canary_kdev(unsigned long long dev)
{
	return ((__u32)major((dev_t)dev) << 20) | (__u32)minor((dev_t)dev);
}

static int hex_span(const char *s, const char *end)
{
	size_t n;

	if (!s || !end || end < s)
		return 0;
	n = (size_t)(end - s);
	if (n < 8 || n > 16)
		return 0;
	for (; s < end; s++) {
		if (!isxdigit((unsigned char)*s))
			return 0;
	}
	return 1;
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
	if (strstr(base, CANARY_NAME_MARK) && strstr(base, CANARY_SUFFIX))
		return 1;
	{
		const char *dot = strrchr(base, '.');

		if (!dot)
			return 0;
		if (strncmp(base, "Invoice-", 8) == 0 && strcmp(dot, ".pdf") == 0)
			return hex_span(base + 8, dot);
		if (strncmp(base, "Meeting-notes-", 14) == 0 &&
		    strcmp(dot, ".docx") == 0)
			return hex_span(base + 14, dot);
		if (strncmp(base, "IMG_", 4) == 0 && strcmp(dot, ".jpg") == 0)
			return hex_span(base + 4, dot);
	}
	return 0;
}

struct canary *canary_match_inode(struct canary_set *set, __u64 ino, __u32 dev,
				  __u32 tgid, const char *basename)
{
	unsigned i;

	if (!set || ino == 0)
		return NULL;
	for (i = 0; i < set->n; i++) {
		struct canary *c = &set->items[i];
		const char *base;
		int dev_ok, name_ok = 0;

		if (!c->live)
			continue;
		if (c->ino != ino)
			continue;
		dev_ok = (c->dev == 0 || dev == 0 || c->dev == dev);
		base = strrchr(c->path, '/');
		base = base ? base + 1 : c->path;
		if (basename && basename[0] && strcmp(base, basename) == 0)
			name_ok = 1;
		if (!dev_ok && !name_ok)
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
	c->dev = canary_kdev((unsigned long long)st.st_dev);
	c->size = (__u64)st.st_size;
	c->nlink = (__u32)st.st_nlink;
	c->mtime_ns = timespec_ns(&st.st_mtim);
	c->live = 1;
	return 0;
}

static int write_canary_body(int fd, int kind, const char *id)
{
	int n = 0;

	if (kind == 0) {
		n = dprintf(fd,
			    "%%PDF-1.4\n"
			    "%% %s decoy %s\n"
			    "1 0 obj\n<< /Type /Catalog >>\nendobj\n",
			    CANARY_MAGIC, id);
	} else if (kind == 2) {
		static const unsigned char jpg[] = {
			0xff, 0xd8, 0xff, 0xe0, 0x00, 0x10, 'J', 'F', 'I', 'F',
			0x00, 0x01, 0x01, 0x00, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00
		};

		if (write(fd, jpg, sizeof(jpg)) == (ssize_t)sizeof(jpg))
			n = dprintf(fd, "%s %s\n", CANARY_MAGIC, id);
	} else {
		if (write(fd, "PK\x03\x04", 4) == 4)
			n = dprintf(fd, "%s %s\nMeeting notes\n", CANARY_MAGIC,
				    id);
	}
	return n > 0 ? 0 : -1;
}

static int write_canary_file(const char *path, int kind, uid_t uid, gid_t gid)
{
	int fd, n;

	fd = open(path, O_CREAT | O_EXCL | O_WRONLY, 0644);
	if (fd < 0)
		return -1;
	n = write_canary_body(fd, kind, "decoy");
	if (n == 0) {
		/* Directory owner. Non-root may not be allowed to chown. */
		(void)fchown(fd, uid, gid);
		(void)fchmod(fd, 0644);
	}
	close(fd);
	if (n != 0)
		unlink(path);
	return n;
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

static int ensure_fanotify(struct canary_set *set, const char *dir)
{
	if (set->fan_fd >= 0) {
		if (fanotify_mark(set->fan_fd, FAN_MARK_ADD,
				  FAN_CLOSE_WRITE | FAN_MODIFY | FAN_EVENT_ON_CHILD,
				  AT_FDCWD, dir) != 0)
			return -1;
		return 0;
	}
	set->fan_fd = fanotify_init(FAN_CLOEXEC | FAN_NONBLOCK | FAN_CLASS_NOTIF,
				    O_RDONLY | O_CLOEXEC);
	if (set->fan_fd < 0) {
		set->fan_fd = -1;
		return -1;
	}
	if (fanotify_mark(set->fan_fd, FAN_MARK_ADD,
			  FAN_CLOSE_WRITE | FAN_MODIFY | FAN_EVENT_ON_CHILD,
			  AT_FDCWD, dir) != 0) {
		close(set->fan_fd);
		set->fan_fd = -1;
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
	/* Watches are installed in canary_arm after every file is snapshotted.
	 * Arming first would trip the daemon's own create/close.
	 */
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
			int kind = (int)((i + (unsigned)tries) % 3);
			const char *prefix = "Invoice-";
			const char *ext = ".pdf";

			if (kind == 1) {
				prefix = "Meeting-notes-";
				ext = ".docx";
			} else if (kind == 2) {
				prefix = "IMG_";
				ext = ".jpg";
			}
			if (tries)
				snprintf(c->path, sizeof(c->path), "%s/%s%s%x%s",
					 dir, prefix, hex, tries, ext);
			else
				snprintf(c->path, sizeof(c->path), "%s/%s%s%s", dir,
					 prefix, hex, ext);
			if (write_canary_file(c->path, kind, st.st_uid,
					      st.st_gid) == 0)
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
		fprintf(stderr, "entropy-guard canary: decoy %s (inode=%llu)\n",
			c->path, (unsigned long long)c->ino);
		set->n++;
	}
	return 0;
}

static void drain_watch_fds(struct canary_set *set)
{
	if (set->fan_fd >= 0) {
		char fbuf[4096];
		ssize_t n;

		while ((n = read(set->fan_fd, fbuf, sizeof(fbuf))) > 0) {
			struct fanotify_event_metadata *meta =
				(struct fanotify_event_metadata *)fbuf;

			while (FAN_EVENT_OK(meta, n)) {
				if (meta->fd >= 0)
					close(meta->fd);
				meta = FAN_EVENT_NEXT(meta, n);
			}
		}
	}
	if (set->inotify_fd >= 0) {
		char buf[4096];

		while (read(set->inotify_fd, buf, sizeof(buf)) > 0)
			;
	}
}

int canary_arm(struct canary_set *set)
{
	unsigned i;
	char dirs[CANARY_MAX][CANARY_PATH_LEN];
	unsigned ndir = 0;

	if (!set)
		return -1;
	if (set->armed)
		return 0;
	(void)ensure_inotify(set);
	for (i = 0; i < set->n; i++) {
		char dir[CANARY_PATH_LEN];
		char *slash;
		unsigned d;
		int seen = 0;

		if (snapshot(&set->items[i]) != 0)
			continue;
		snprintf(dir, sizeof(dir), "%s", set->items[i].path);
		slash = strrchr(dir, '/');
		if (!slash || slash == dir)
			continue;
		*slash = '\0';
		for (d = 0; d < ndir; d++) {
			if (strcmp(dirs[d], dir) == 0) {
				seen = 1;
				break;
			}
		}
		if (!seen && ndir < CANARY_MAX) {
			snprintf(dirs[ndir], sizeof(dirs[ndir]), "%s", dir);
			ndir++;
		}
		watch_one(set, &set->items[i]);
	}
	for (i = 0; i < ndir; i++)
		(void)ensure_fanotify(set, dirs[i]);
	drain_watch_fds(set);
	set->armed = 1;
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
	if (set->fan_fd >= 0) {
		close(set->fan_fd);
		set->fan_fd = -1;
	}
	set->n = 0;
	set->armed = 0;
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

	if (set->fan_fd >= 0) {
		char fbuf[4096];
		ssize_t n = read(set->fan_fd, fbuf, sizeof(fbuf));

		if (n > 0) {
			struct fanotify_event_metadata *meta =
				(struct fanotify_event_metadata *)fbuf;

			while (FAN_EVENT_OK(meta, n)) {
				if (meta->fd >= 0) {
					struct stat st;

					if (fstat(meta->fd, &st) == 0) {
						__u32 pid = (__u32)meta->pid;

						if (canary_pid_is_self(set, pid)) {
							close(meta->fd);
							meta = FAN_EVENT_NEXT(meta, n);
							continue;
						}
						{
							struct canary *c = canary_match_inode(
								set, (__u64)st.st_ino,
								canary_kdev((unsigned long long)
										    st.st_dev),
								pid, NULL);

							if (c) {
								close(meta->fd);
								hit = mark_tripped(c, "fanotify");
								if (hit)
									return hit;
							}
						}
					}
					close(meta->fd);
				}
				meta = FAN_EVENT_NEXT(meta, n);
			}
		}
	}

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
