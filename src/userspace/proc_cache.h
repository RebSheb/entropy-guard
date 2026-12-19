/* SPDX-License-Identifier: Dual BSD/GPL
 *
 * Userspace view of the exec/fork/exit process cache.
 * BPF fills identity at lifecycle events. Userspace seeds /proc at start
 * and uses /proc only on a cache miss while the process is still alive.
 *
 * Copyright (c) 2026. All rights reserved. Personal project; not open source.
 */

#ifndef ENTROPY_GUARD_PROC_CACHE_H
#define ENTROPY_GUARD_PROC_CACHE_H

#include <stddef.h>
#include <stdint.h>

#include "proc.h"

#define PROC_CACHE_SLOTS 512

struct proc_cache {
	struct eg_proc_ident slots[PROC_CACHE_SLOTS];
	int map_fd; /* entropy BPF proc_ident map, or -1 */
	int map_fd2; /* LSM BPF proc_ident map, or -1 */
	int proc_fs_ok; /* 1 if /proc/<tgid> is the kernel tgid */
	unsigned nlive;
	unsigned ntomb;
};

void proc_cache_init(struct proc_cache *c);
void proc_cache_bind_map(struct proc_cache *c, int map_fd);
void proc_cache_bind_map2(struct proc_cache *c, int map_fd);
void proc_cache_set_proc_fs(struct proc_cache *c, int ok);

/* Insert or replace. Used by tests and by resolve. */
struct eg_proc_ident *proc_cache_put(struct proc_cache *c,
				     const struct eg_proc_ident *id);

const struct eg_proc_ident *proc_cache_get(const struct proc_cache *c,
					   __u32 tgid);

/* BPF map first when bound, then cache, then /proc if tgid is still alive
 * and /proc ids match kernel tgids. Exec is not logged, so a bound map is
 * re-read on every resolve.
 */
const struct eg_proc_ident *proc_cache_resolve(struct proc_cache *c, __u32 tgid);

/* Walk /proc once at daemon start so processes that exec'd earlier have a slot. */
unsigned proc_cache_seed_proc(struct proc_cache *c);

/* Read one tgid from /proc. 0 on success. */
int proc_cache_read_proc(__u32 tgid, struct eg_proc_ident *out);

void proc_cache_note_exit(struct proc_cache *c, __u32 tgid);

unsigned proc_cache_count(const struct proc_cache *c);

/* Copy exe into dst. Empty string if unknown. */
void proc_cache_exe(const struct proc_cache *c, __u32 tgid, char *dst,
		    size_t dst_sz);

__u32 proc_cache_ppid(const struct proc_cache *c, __u32 tgid);

#endif /* ENTROPY_GUARD_PROC_CACHE_H */
