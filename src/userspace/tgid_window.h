/* SPDX-License-Identifier: Dual BSD/GPL
 *
 * Per-tgid window math: write count, byte total, mean and max sample entropy.
 * Userspace reference used by tests. The probe aggregates the same fields in
 * eBPF and exports a window summary on the ring buffer (entropy_event).
 */

#ifndef ENTROPY_GUARD_TGID_WINDOW_H
#define ENTROPY_GUARD_TGID_WINDOW_H

#include "entropy.h"

/* One vfs_write sample. Distinct from entropy_event, which is a window. */
struct entropy_sample {
	__u32 tgid;
	__u32 write_len;
	__u16 entropy_mbit;
};

struct tgid_window {
	__u32 tgid;
	__u64 writes;
	__u64 bytes;
	__u64 entropy_sum_mbit;
	__u16 entropy_max_mbit;
};

#define TGID_WINDOW_SET_MAX 16

struct tgid_window_set {
	struct tgid_window slots[TGID_WINDOW_SET_MAX];
	unsigned used;
};

static inline void tgid_window_init(struct tgid_window *w, __u32 tgid)
{
	w->tgid = tgid;
	w->writes = 0;
	w->bytes = 0;
	w->entropy_sum_mbit = 0;
	w->entropy_max_mbit = 0;
}

static inline int tgid_window_add(struct tgid_window *w,
				  const struct entropy_sample *e)
{
	if (!w || !e)
		return -1;
	if (w->writes == 0)
		w->tgid = e->tgid;
	else if (w->tgid != e->tgid)
		return -1;

	w->writes++;
	w->bytes += e->write_len;
	w->entropy_sum_mbit += e->entropy_mbit;
	if (e->entropy_mbit > w->entropy_max_mbit)
		w->entropy_max_mbit = e->entropy_mbit;
	return 0;
}

static inline __u16 tgid_window_mean_mbit(const struct tgid_window *w)
{
	if (!w || w->writes == 0)
		return 0;
	return (__u16)(w->entropy_sum_mbit / w->writes);
}

static inline struct tgid_window *tgid_window_lookup(struct tgid_window_set *set,
						     __u32 tgid)
{
	unsigned i;

	if (!set)
		return NULL;
	for (i = 0; i < set->used; i++) {
		if (set->slots[i].tgid == tgid)
			return &set->slots[i];
	}
	if (set->used >= TGID_WINDOW_SET_MAX)
		return NULL;
	tgid_window_init(&set->slots[set->used], tgid);
	return &set->slots[set->used++];
}

static inline int tgid_window_observe(struct tgid_window_set *set,
				      const struct entropy_sample *e)
{
	struct tgid_window *w;

	if (!set || !e)
		return -1;
	w = tgid_window_lookup(set, e->tgid);
	if (!w)
		return -1;
	return tgid_window_add(w, e);
}

#endif /* ENTROPY_GUARD_TGID_WINDOW_H */
