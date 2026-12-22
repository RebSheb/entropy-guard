/* SPDX-License-Identifier: Dual BSD/GPL
 *
 * In-memory telemetry for /metrics and `entropy-guard status`.
 * JSONL and journald stay the durable record; this is a bounded view of
 * recent windows per tgid (a series, not only the latest sample).
 *
 * Copyright (c) 2026. All rights reserved. Personal project; not open source.
 */

#ifndef ENTROPY_GUARD_TELEMETRY_H
#define ENTROPY_GUARD_TELEMETRY_H

#include <stdio.h>
#include <string.h>
#include <time.h>

#include "entropy.h"
#include "magic.h"
#include "proc.h"

#define TELEM_TGIDS 32
#define TELEM_SERIES 8
#define TELEM_MAGIC_EX 4
#define TELEM_TOP 8

struct telem_point {
	__u64 ktime_ns;
	__u64 bytes;
	__u32 writes;
	__u16 entropy_max_mbit;
	__u16 entropy_mean_mbit;
	__u32 magic_flips;
	__u32 opens; /* file_open interest folded into this tgid window */
	__u32 reads; /* read-then-overwrite interest in this window */
	__u8 escalated;
	__u8 _pad[3];
};

struct telem_magic_ex {
	__u64 ktime_ns;
	__u64 ino;
	__u32 tgid;
	__u8 from;
	__u8 to;
	__u8 _pad[2];
	char comm[ENTROPY_COMM_LEN];
};

struct telem_proc {
	__u32 tgid;
	__u32 uid;
	__u32 warns;
	__u32 actions;
	__u32 magic_flips;
	__u32 last_window_flips; /* flips already counted for last_ktime */
	__u64 last_ktime;
	__u64 cgroup_id;
	__u8 in_use;
	__u8 nseries;
	__u8 head; /* next write index */
	__u8 match_inert; /* 1 if a named deny/freeze stayed inert */
	__u64 window_ns;
	char comm[ENTROPY_COMM_LEN];
	/* Last rule that applied to this tgid. via is "policy" or an allowlist
	 * kind (allow-comm, allow-exe, allow-cgroup, allow-container). Empty
	 * via means no rule matched. allow_* is set when an allowlist matched
	 * and the primary match is a policy rule.
	 */
	char match_via[24];
	char match_name[64];
	char match_action[16];
	char allow_via[24];
	char allow_name[128];
	char allow_action[16];
	struct telem_point series[TELEM_SERIES];
};

#define TELEM_CTRS 8
#define TELEM_FREEZE_WHY 8

struct telem_score {
	__u32 tgid;
	__u32 score; /* 0-100 */
	char comm[ENTROPY_COMM_LEN];
	__u8 in_use;
};

struct telem_ctr_score {
	__u32 score; /* 0-100 */
	__u8 in_use;
	char id[64];
	char name[64];
	char image[96];
};

struct telem_why {
	char why[24];
	__u64 n;
	__u8 in_use;
};

struct telem_ctr {
	char id[64];
	char name[64];
	char image[96];
	__u64 windows;
	__u8 in_use;
};

#define TELEM_LEDGER_EX 8
#define TELEM_IDENT TELEM_TOP

struct telem_ident {
	__u32 tgid;
	__u32 ppid;
	__u32 uid;
	__u32 _pad;
	__u64 cgroup_id;
	char exe[EG_PROC_EXE_LEN];
	char pexe[EG_PROC_EXE_LEN]; /* parent binary, when the cache has it */
	char container_id[64];
	char container_name[64];
	char container_image[96];
	__u8 in_use;
};

/* Last ledger ops for a tgid, kept off the hot ranking. Basename only. */
#define TELEM_LAST_OPS 4
#define TELEM_OP_BASE 48

struct telem_op {
	__u64 inode;
	__u8 op;
	char base[TELEM_OP_BASE];
};

struct telem_ops {
	__u32 tgid;
	__u8 in_use;
	__u8 n;
	__u8 head;
	__u64 seq;
	struct telem_op op[TELEM_LAST_OPS];
};

/* Open/read counts that arrived before the window record. */
struct telem_pend {
	__u32 tgid;
	__u32 opens;
	__u32 reads;
	__u8 in_use;
	__u64 seq;
};

/* Rule seen before the tgid had a window slot. */
struct telem_rule_stash {
	__u32 tgid;
	__u8 in_use;
	__u8 inert;
	__u8 have_allow;
	__u64 seq;
	char via[24];
	char name[64];
	char action[16];
	char allow_via[24];
	char allow_name[128];
	char allow_action[16];
};

struct telem_ledger_ex {
	__u64 inode;
	__u32 tgid;
	__u32 dev;
	__u8 op;
	__u8 _pad[3];
	char path[48];
};

struct telem_ledger_top {
	__u32 tgid;
	__u32 n;
	char comm[ENTROPY_COMM_LEN];
	__u8 in_use;
};

struct telemetry {
	struct telem_proc procs[TELEM_TGIDS];
	struct telem_ctr ctrs[TELEM_CTRS];
	struct telem_magic_ex magic_ex[TELEM_MAGIC_EX];
	__u8 magic_i;
	__u8 _pad[7];
	__u64 windows;
	__u64 canary_trips;
	__u64 freezes_dry_run;
	__u64 freezes_real;
	__u64 freezes_allowlisted;
	__u64 magic_flips;
	__u64 warns;
	__u64 actions;
	__u64 ringbuf_drops; /* BPF reserves that failed (entropy + LSM) */
	__u64 ringbuf_lag_bytes; /* unread bytes in the entropy ring (gauge) */
	__u64 high_entropy_windows;
	__u16 high_entropy_mbit; /* count windows with entropy_max >= this */
	__u16 _pad_high;
	__u64 start_s;
	__u64 last_update_s;
	__u64 last_scrape_s;
	struct telem_score tgid_scores[TELEM_TOP];
	struct telem_ctr_score ctr_scores[TELEM_TOP];
	struct telem_why freeze_denied[TELEM_FREEZE_WHY];
	__u64 proc_cache_entries;
	__u64 proc_cache_live;
	__u64 ledger_events;
	__u64 ledger_rewrites;
	__u64 ledger_renames;
	__u64 ledger_unlinks;
	__u64 ledger_canaries;
	__u64 ledger_opens;
	__u64 ledger_read_overwrites;
	__u64 ledger_mmaps;
	struct telem_ledger_top ledger_top[TELEM_TOP];
	struct telem_ledger_ex ledger_ex[TELEM_LEDGER_EX];
	__u8 ledger_ex_i;
	__u8 _pad_led[7];
	struct telem_ident idents[TELEM_IDENT];
	struct telem_ops ops[TELEM_TGIDS];
	struct telem_pend pend[TELEM_TGIDS];
	struct telem_rule_stash rule_stash[TELEM_TGIDS];
	__u64 side_seq;
};

static inline __u64 telem_now_s(void)
{
	struct timespec ts;

	if (clock_gettime(CLOCK_REALTIME, &ts) != 0)
		return 0;
	return (__u64)ts.tv_sec;
}

static inline __u32 telem_score_cap(__u32 score)
{
	return score > 100 ? 100 : score;
}

static inline void telemetry_touch(struct telemetry *t)
{
	if (t)
		t->last_update_s = telem_now_s();
}

static inline void telemetry_init(struct telemetry *t)
{
	if (!t)
		return;
	memset(t, 0, sizeof(*t));
	t->high_entropy_mbit = ENTROPY_HIGH_MBIT;
	t->start_s = telem_now_s();
	t->last_update_s = t->start_s;
}

static inline void telem_copy_comm(char *dst, const char *src)
{
	size_t i;

	if (!dst)
		return;
	for (i = 0; i < ENTROPY_COMM_LEN; i++)
		dst[i] = 0;
	if (!src)
		return;
	for (i = 0; i < ENTROPY_COMM_LEN - 1 && src[i]; i++)
		dst[i] = src[i];
}

static inline struct telem_proc *telem_get(struct telemetry *t, __u32 tgid)
{
	unsigned i, victim;
	__u64 oldest;

	if (!t || tgid == 0)
		return NULL;
	for (i = 0; i < TELEM_TGIDS; i++) {
		if (t->procs[i].in_use && t->procs[i].tgid == tgid)
			return &t->procs[i];
	}
	for (i = 0; i < TELEM_TGIDS; i++) {
		if (!t->procs[i].in_use) {
			memset(&t->procs[i], 0, sizeof(t->procs[i]));
			t->procs[i].in_use = 1;
			t->procs[i].tgid = tgid;
			return &t->procs[i];
		}
	}
	victim = 0;
	oldest = t->procs[0].last_ktime;
	for (i = 1; i < TELEM_TGIDS; i++) {
		if (t->procs[i].last_ktime < oldest) {
			oldest = t->procs[i].last_ktime;
			victim = i;
		}
	}
	memset(&t->procs[victim], 0, sizeof(t->procs[victim]));
	t->procs[victim].in_use = 1;
	t->procs[victim].tgid = tgid;
	return &t->procs[victim];
}

static inline struct telem_proc *telem_find(struct telemetry *t, __u32 tgid)
{
	unsigned i;

	if (!t || tgid == 0)
		return NULL;
	for (i = 0; i < TELEM_TGIDS; i++) {
		if (t->procs[i].in_use && t->procs[i].tgid == tgid)
			return &t->procs[i];
	}
	return NULL;
}

static inline const char *telem_base(const char *path)
{
	const char *s, *b;

	if (!path || !path[0])
		return "";
	b = path;
	for (s = path; *s; s++) {
		if (*s == '/' && s[1])
			b = s + 1;
	}
	return b;
}

static inline const char *telem_op_name(__u8 op)
{
	if (op == 1)
		return "rewrite";
	if (op == 2)
		return "rename";
	if (op == 3)
		return "unlink";
	if (op == 4)
		return "canary";
	if (op == 5)
		return "open";
	if (op == 6)
		return "read_overwrite";
	if (op == 7)
		return "mmap";
	return "unknown";
}

static inline struct telem_ops *telem_ops_slot(struct telemetry *t, __u32 tgid)
{
	unsigned i, victim = 0;
	__u64 oldest;

	if (!t || tgid == 0)
		return NULL;
	for (i = 0; i < TELEM_TGIDS; i++) {
		if (t->ops[i].in_use && t->ops[i].tgid == tgid)
			return &t->ops[i];
	}
	for (i = 0; i < TELEM_TGIDS; i++) {
		if (!t->ops[i].in_use) {
			memset(&t->ops[i], 0, sizeof(t->ops[i]));
			t->ops[i].in_use = 1;
			t->ops[i].tgid = tgid;
			return &t->ops[i];
		}
	}
	oldest = t->ops[0].seq;
	for (i = 1; i < TELEM_TGIDS; i++) {
		if (t->ops[i].seq < oldest) {
			oldest = t->ops[i].seq;
			victim = i;
		}
	}
	memset(&t->ops[victim], 0, sizeof(t->ops[victim]));
	t->ops[victim].in_use = 1;
	t->ops[victim].tgid = tgid;
	return &t->ops[victim];
}

static inline const struct telem_ops *telem_ops_of(const struct telemetry *t,
						   __u32 tgid)
{
	unsigned i;

	if (!t || tgid == 0)
		return NULL;
	for (i = 0; i < TELEM_TGIDS; i++) {
		if (t->ops[i].in_use && t->ops[i].tgid == tgid)
			return &t->ops[i];
	}
	return NULL;
}

static inline const struct telem_op *telem_op_at(const struct telem_ops *s,
						 __u8 age)
{
	__u8 idx;

	if (!s || age >= s->n)
		return NULL;
	idx = (__u8)((s->head + TELEM_LAST_OPS - s->n + age) % TELEM_LAST_OPS);
	return &s->op[idx];
}

static inline void telem_note_op(struct telemetry *t, __u32 tgid, __u64 inode,
				 __u8 op, const char *path)
{
	struct telem_ops *s;
	struct telem_op *slot;
	const char *base;
	unsigned i;

	s = telem_ops_slot(t, tgid);
	if (!s)
		return;
	slot = &s->op[s->head];
	memset(slot, 0, sizeof(*slot));
	slot->inode = inode;
	slot->op = op;
	base = telem_base(path);
	for (i = 0; i + 1 < sizeof(slot->base) && base[i]; i++)
		slot->base[i] = base[i];
	s->head = (__u8)((s->head + 1) % TELEM_LAST_OPS);
	if (s->n < TELEM_LAST_OPS)
		s->n++;
	t->side_seq++;
	s->seq = t->side_seq;
}

static inline struct telem_pend *telem_pend_find(struct telemetry *t, __u32 tgid,
						 int create)
{
	unsigned i, victim = 0;
	__u64 oldest;

	if (!t || tgid == 0)
		return NULL;
	for (i = 0; i < TELEM_TGIDS; i++) {
		if (t->pend[i].in_use && t->pend[i].tgid == tgid)
			return &t->pend[i];
	}
	if (!create)
		return NULL;
	for (i = 0; i < TELEM_TGIDS; i++) {
		if (!t->pend[i].in_use) {
			memset(&t->pend[i], 0, sizeof(t->pend[i]));
			t->pend[i].in_use = 1;
			t->pend[i].tgid = tgid;
			return &t->pend[i];
		}
	}
	oldest = t->pend[0].seq;
	for (i = 1; i < TELEM_TGIDS; i++) {
		if (t->pend[i].seq < oldest) {
			oldest = t->pend[i].seq;
			victim = i;
		}
	}
	memset(&t->pend[victim], 0, sizeof(t->pend[victim]));
	t->pend[victim].in_use = 1;
	t->pend[victim].tgid = tgid;
	return &t->pend[victim];
}

static inline struct telem_point *telem_series_mut(struct telem_proc *p,
						   __u8 age_from_oldest)
{
	__u8 idx;

	if (!p || age_from_oldest >= p->nseries)
		return NULL;
	idx = (__u8)((p->head + TELEM_SERIES - p->nseries + age_from_oldest) %
		     TELEM_SERIES);
	return &p->series[idx];
}

static inline void telem_copy_field(char *dst, size_t dst_sz, const char *src)
{
	size_t i;

	if (!dst || dst_sz == 0)
		return;
	dst[0] = '\0';
	if (!src)
		return;
	for (i = 0; i + 1 < dst_sz && src[i]; i++)
		dst[i] = src[i];
	dst[i] = '\0';
}

static inline struct telem_rule_stash *telem_stash_find(struct telemetry *t,
							__u32 tgid, int create)
{
	unsigned i, victim = 0;
	__u64 oldest;

	if (!t || tgid == 0)
		return NULL;
	for (i = 0; i < TELEM_TGIDS; i++) {
		if (t->rule_stash[i].in_use && t->rule_stash[i].tgid == tgid)
			return &t->rule_stash[i];
	}
	if (!create)
		return NULL;
	for (i = 0; i < TELEM_TGIDS; i++) {
		if (!t->rule_stash[i].in_use) {
			memset(&t->rule_stash[i], 0, sizeof(t->rule_stash[i]));
			t->rule_stash[i].in_use = 1;
			t->rule_stash[i].tgid = tgid;
			return &t->rule_stash[i];
		}
	}
	oldest = t->rule_stash[0].seq;
	for (i = 1; i < TELEM_TGIDS; i++) {
		if (t->rule_stash[i].seq < oldest) {
			oldest = t->rule_stash[i].seq;
			victim = i;
		}
	}
	memset(&t->rule_stash[victim], 0, sizeof(t->rule_stash[victim]));
	t->rule_stash[victim].in_use = 1;
	t->rule_stash[victim].tgid = tgid;
	return &t->rule_stash[victim];
}

static inline void telem_apply_stash(struct telemetry *t, struct telem_proc *p)
{
	struct telem_rule_stash *s;

	if (!t || !p)
		return;
	s = telem_stash_find(t, p->tgid, 0);
	if (!s)
		return;
	if (s->via[0]) {
		telem_copy_field(p->match_via, sizeof(p->match_via), s->via);
		telem_copy_field(p->match_name, sizeof(p->match_name), s->name);
		telem_copy_field(p->match_action, sizeof(p->match_action),
				 s->action);
		p->match_inert = s->inert;
	}
	if (s->have_allow) {
		telem_copy_field(p->allow_via, sizeof(p->allow_via), s->allow_via);
		telem_copy_field(p->allow_name, sizeof(p->allow_name),
				 s->allow_name);
		telem_copy_field(p->allow_action, sizeof(p->allow_action),
				 s->allow_action);
		if (!p->match_via[0]) {
			telem_copy_field(p->match_via, sizeof(p->match_via),
					 s->allow_via);
			telem_copy_field(p->match_name, sizeof(p->match_name),
					 s->allow_name);
			telem_copy_field(p->match_action, sizeof(p->match_action),
					 s->allow_action);
			p->match_inert = 0;
		}
	}
	s->in_use = 0;
}

static inline void telem_clear_rule(struct telem_proc *p)
{
	if (!p)
		return;
	p->match_via[0] = '\0';
	p->match_name[0] = '\0';
	p->match_action[0] = '\0';
	p->allow_via[0] = '\0';
	p->allow_name[0] = '\0';
	p->allow_action[0] = '\0';
	p->match_inert = 0;
}

static inline void telem_note_magic(struct telemetry *t, const struct entropy_event *e)
{
	struct telem_magic_ex *ex;

	if (!t || !e || e->magic_flips == 0)
		return;
	ex = &t->magic_ex[t->magic_i % TELEM_MAGIC_EX];
	memset(ex, 0, sizeof(*ex));
	ex->ktime_ns = e->ktime_ns;
	ex->ino = e->magic_ino;
	ex->tgid = e->tgid;
	ex->from = e->magic_from;
	ex->to = e->magic_to;
	telem_copy_comm(ex->comm, e->comm);
	t->magic_i = (__u8)((t->magic_i + 1) % TELEM_MAGIC_EX);
}

/* Eight container label slots. A new id replaces the slot with the fewest windows. */
static inline void telemetry_note_container(struct telemetry *t, const char *id,
					   const char *name, const char *image)
{
	unsigned i, free_i = TELEM_CTRS;
	size_t n;

	if (!t || !id || !id[0])
		return;
	for (i = 0; i < TELEM_CTRS; i++) {
		if (!t->ctrs[i].in_use) {
			if (free_i == TELEM_CTRS)
				free_i = i;
			continue;
		}
		if (strncmp(t->ctrs[i].id, id, sizeof(t->ctrs[i].id)) == 0) {
			t->ctrs[i].windows++;
			return;
		}
	}
	if (free_i == TELEM_CTRS) {
		free_i = 0;
		for (i = 1; i < TELEM_CTRS; i++) {
			if (t->ctrs[i].windows < t->ctrs[free_i].windows)
				free_i = i;
		}
	}
	memset(&t->ctrs[free_i], 0, sizeof(t->ctrs[free_i]));
	t->ctrs[free_i].in_use = 1;
	t->ctrs[free_i].windows = 1;
	n = strlen(id);
	if (n >= sizeof(t->ctrs[free_i].id))
		n = sizeof(t->ctrs[free_i].id) - 1;
	memcpy(t->ctrs[free_i].id, id, n);
	if (name)
		snprintf(t->ctrs[free_i].name, sizeof(t->ctrs[free_i].name), "%s", name);
	if (image)
		snprintf(t->ctrs[free_i].image, sizeof(t->ctrs[free_i].image), "%s", image);
}

static inline void telemetry_on_window(struct telemetry *t,
				       const struct entropy_event *e)
{
	struct telem_proc *p;
	struct telem_point pt;
	int same;

	if (!t || !e || e->tgid == 0)
		return;
	p = telem_get(t, e->tgid);
	if (!p)
		return;
	p->uid = e->uid;
	if (e->cgroup_id)
		p->cgroup_id = e->cgroup_id;
	if (e->comm[0])
		telem_copy_comm(p->comm, e->comm);

	memset(&pt, 0, sizeof(pt));
	pt.ktime_ns = e->ktime_ns;
	pt.bytes = e->bytes;
	pt.writes = e->writes;
	pt.entropy_max_mbit = e->entropy_max_mbit;
	pt.entropy_mean_mbit = e->entropy_mean_mbit;
	pt.magic_flips = e->magic_flips;
	pt.escalated = e->escalated;

	same = p->nseries && p->last_ktime == e->ktime_ns;
	if (same) {
		__u8 idx = (p->head + TELEM_SERIES - 1) % TELEM_SERIES;

		/* A re-emitted window keeps open/read interest already folded in. */
		pt.opens = p->series[idx].opens;
		pt.reads = p->series[idx].reads;
		p->series[idx] = pt;
		if (e->magic_flips > p->last_window_flips) {
			__u32 d = e->magic_flips - p->last_window_flips;

			p->magic_flips += d;
			t->magic_flips += d;
		}
		p->last_window_flips = e->magic_flips;
	} else {
		{
			struct telem_pend *pend = telem_pend_find(t, e->tgid, 0);

			if (pend) {
				pt.opens += pend->opens;
				pt.reads += pend->reads;
				pend->in_use = 0;
			}
		}
		p->series[p->head] = pt;
		p->head = (p->head + 1) % TELEM_SERIES;
		if (p->nseries < TELEM_SERIES)
			p->nseries++;
		p->last_ktime = e->ktime_ns;
		p->last_window_flips = e->magic_flips;
		p->magic_flips += e->magic_flips;
		t->magic_flips += e->magic_flips;
		t->windows++;
		telem_clear_rule(p);
		telem_apply_stash(t, p);
	}
	if (e->window_ns)
		p->window_ns = e->window_ns;
	if (e->magic_flips)
		telem_note_magic(t, e);
	if (!same && e->samples && t->high_entropy_mbit &&
	    e->entropy_max_mbit >= t->high_entropy_mbit)
		t->high_entropy_windows++;
	telemetry_touch(t);
}

/* Fold open/read interest into the current tgid window, or hold it until
 * that window record arrives. Does not create a hot slot and does not emit
 * a per-open record.
 */
static inline void telemetry_note_interest(struct telemetry *t, __u32 tgid,
					   __u64 ktime_ns, __u32 opens,
					   __u32 reads)
{
	struct telem_proc *p;
	struct telem_point *pt;
	struct telem_pend *pend;

	if (!t || tgid == 0 || (opens == 0 && reads == 0))
		return;
	p = telem_find(t, tgid);
	if (p && p->nseries && p->window_ns && ktime_ns >= p->last_ktime &&
	    ktime_ns < p->last_ktime + p->window_ns) {
		pt = telem_series_mut(p, (__u8)(p->nseries - 1));
		if (pt) {
			pt->opens += opens;
			pt->reads += reads;
			telemetry_touch(t);
			return;
		}
	}
	pend = telem_pend_find(t, tgid, 1);
	if (!pend)
		return;
	pend->opens += opens;
	pend->reads += reads;
	t->side_seq++;
	pend->seq = t->side_seq;
	telemetry_touch(t);
}

static inline void telemetry_set_rule(struct telemetry *t, __u32 tgid,
				      const char *via, const char *name,
				      const char *action, int inert)
{
	struct telem_proc *p;
	struct telem_rule_stash *s;

	if (!t || tgid == 0 || !via || !via[0])
		return;
	p = telem_find(t, tgid);
	if (p) {
		telem_copy_field(p->match_via, sizeof(p->match_via), via);
		telem_copy_field(p->match_name, sizeof(p->match_name), name);
		telem_copy_field(p->match_action, sizeof(p->match_action),
				 action);
		p->match_inert = inert ? 1 : 0;
		s = telem_stash_find(t, tgid, 0);
		if (s)
			s->in_use = 0;
		telemetry_touch(t);
		return;
	}
	s = telem_stash_find(t, tgid, 1);
	if (!s)
		return;
	telem_copy_field(s->via, sizeof(s->via), via);
	telem_copy_field(s->name, sizeof(s->name), name);
	telem_copy_field(s->action, sizeof(s->action), action);
	s->inert = inert ? 1 : 0;
	t->side_seq++;
	s->seq = t->side_seq;
	telemetry_touch(t);
}

static inline void telemetry_set_allow(struct telemetry *t, __u32 tgid,
				       const char *via, const char *name,
				       const char *action)
{
	struct telem_proc *p;
	struct telem_rule_stash *s;

	if (!t || tgid == 0 || !via || !via[0])
		return;
	p = telem_find(t, tgid);
	if (p) {
		telem_copy_field(p->allow_via, sizeof(p->allow_via), via);
		telem_copy_field(p->allow_name, sizeof(p->allow_name), name);
		telem_copy_field(p->allow_action, sizeof(p->allow_action),
				 action);
		if (!p->match_via[0]) {
			telem_copy_field(p->match_via, sizeof(p->match_via), via);
			telem_copy_field(p->match_name, sizeof(p->match_name),
					 name);
			telem_copy_field(p->match_action, sizeof(p->match_action),
					 action);
			p->match_inert = 0;
		}
		telemetry_touch(t);
		return;
	}
	s = telem_stash_find(t, tgid, 1);
	if (!s)
		return;
	s->have_allow = 1;
	telem_copy_field(s->allow_via, sizeof(s->allow_via), via);
	telem_copy_field(s->allow_name, sizeof(s->allow_name), name);
	telem_copy_field(s->allow_action, sizeof(s->allow_action), action);
	if (!s->via[0]) {
		telem_copy_field(s->via, sizeof(s->via), via);
		telem_copy_field(s->name, sizeof(s->name), name);
		telem_copy_field(s->action, sizeof(s->action), action);
		s->inert = 0;
	}
	t->side_seq++;
	s->seq = t->side_seq;
	telemetry_touch(t);
}

/* Container label fills the allow slot only when a process allowlist
 * has not already named the rule.
 */
static inline void telemetry_fill_allow(struct telemetry *t, __u32 tgid,
					const char *via, const char *name,
					const char *action)
{
	struct telem_proc *p;
	struct telem_rule_stash *s;

	if (!t || tgid == 0)
		return;
	p = telem_find(t, tgid);
	if (p && p->allow_via[0])
		return;
	s = telem_stash_find(t, tgid, 0);
	if (s && s->have_allow)
		return;
	telemetry_set_allow(t, tgid, via, name, action);
}

static inline void telemetry_on_warn(struct telemetry *t, __u32 tgid)
{
	struct telem_proc *p;

	if (!t)
		return;
	telemetry_touch(t);
	t->warns++;
	p = telem_get(t, tgid);
	if (p)
		p->warns++;
}

static inline void telemetry_on_action(struct telemetry *t, __u32 tgid)
{
	struct telem_proc *p;

	if (!t)
		return;
	telemetry_touch(t);
	t->actions++;
	p = telem_get(t, tgid);
	if (p)
		p->actions++;
}

static inline void telemetry_on_canary(struct telemetry *t)
{
	if (!t)
		return;
	telemetry_touch(t);
	t->canary_trips++;
}

static inline void telemetry_on_freeze(struct telemetry *t, int mode)
{
	if (!t)
		return;
	telemetry_touch(t);
	/* mode: 0 dry-run, 1 real, 2 allowlisted */
	if (mode == 1)
		t->freezes_real++;
	else if (mode == 2)
		t->freezes_allowlisted++;
	else
		t->freezes_dry_run++;
}

static inline void telemetry_on_freeze_denied(struct telemetry *t, const char *why)
{
	unsigned i, free_i = TELEM_FREEZE_WHY;

	if (!t)
		return;
	telemetry_touch(t);
	if (!why || !why[0])
		why = "refused";
	for (i = 0; i < TELEM_FREEZE_WHY; i++) {
		if (!t->freeze_denied[i].in_use) {
			if (free_i == TELEM_FREEZE_WHY)
				free_i = i;
			continue;
		}
		if (strncmp(t->freeze_denied[i].why, why,
			    sizeof(t->freeze_denied[i].why)) == 0) {
			t->freeze_denied[i].n++;
			return;
		}
	}
	if (free_i == TELEM_FREEZE_WHY)
		return;
	memset(&t->freeze_denied[free_i], 0, sizeof(t->freeze_denied[free_i]));
	t->freeze_denied[free_i].in_use = 1;
	t->freeze_denied[free_i].n = 1;
	snprintf(t->freeze_denied[free_i].why, sizeof(t->freeze_denied[free_i].why),
		 "%s", why);
}

static inline void telemetry_clear_scores(struct telemetry *t)
{
	if (!t)
		return;
	memset(t->tgid_scores, 0, sizeof(t->tgid_scores));
	memset(t->ctr_scores, 0, sizeof(t->ctr_scores));
}

static inline void telemetry_set_tgid_score(struct telemetry *t, unsigned i,
					    __u32 tgid, __u32 score,
					    const char *comm)
{
	if (!t || i >= TELEM_TOP || !tgid)
		return;
	memset(&t->tgid_scores[i], 0, sizeof(t->tgid_scores[i]));
	t->tgid_scores[i].in_use = 1;
	t->tgid_scores[i].tgid = tgid;
	t->tgid_scores[i].score = telem_score_cap(score);
	telem_copy_comm(t->tgid_scores[i].comm, comm);
}

static inline void telemetry_set_proc_cache(struct telemetry *t, __u64 entries,
					    __u64 live)
{
	if (!t)
		return;
	t->proc_cache_entries = entries;
	t->proc_cache_live = live;
	telemetry_touch(t);
}

static inline void telemetry_on_ledger(struct telemetry *t, __u32 tgid,
				       __u64 inode, __u32 dev, __u8 op,
				       const char *path)
{
	struct telem_ledger_ex *ex;
	unsigned i;

	if (!t)
		return;
	t->ledger_events++;
	if (op == 1)
		t->ledger_rewrites++;
	else if (op == 2)
		t->ledger_renames++;
	else if (op == 3)
		t->ledger_unlinks++;
	else if (op == 4)
		t->ledger_canaries++;
	else if (op == 5)
		t->ledger_opens++;
	else if (op == 6)
		t->ledger_read_overwrites++;
	else if (op == 7)
		t->ledger_mmaps++;
	ex = &t->ledger_ex[t->ledger_ex_i % TELEM_LEDGER_EX];
	memset(ex, 0, sizeof(*ex));
	ex->tgid = tgid;
	ex->inode = inode;
	ex->dev = dev;
	ex->op = op;
	if (path) {
		for (i = 0; i + 1 < sizeof(ex->path) && path[i]; i++)
			ex->path[i] = path[i];
	}
	t->ledger_ex_i = (__u8)((t->ledger_ex_i + 1) % TELEM_LEDGER_EX);
	telem_note_op(t, tgid, inode, op, path);
	telemetry_touch(t);
}

static inline void telemetry_clear_ledger_top(struct telemetry *t)
{
	if (t)
		memset(t->ledger_top, 0, sizeof(t->ledger_top));
}

static inline void telemetry_set_ledger_top(struct telemetry *t, unsigned i,
					    __u32 tgid, __u32 n, const char *comm)
{
	if (!t || i >= TELEM_TOP || !tgid)
		return;
	memset(&t->ledger_top[i], 0, sizeof(t->ledger_top[i]));
	t->ledger_top[i].in_use = 1;
	t->ledger_top[i].tgid = tgid;
	t->ledger_top[i].n = n;
	telem_copy_comm(t->ledger_top[i].comm, comm);
}

static inline void telemetry_clear_ident(struct telemetry *t)
{
	if (t)
		memset(t->idents, 0, sizeof(t->idents));
}

static inline void telemetry_set_ident(struct telemetry *t, unsigned i, __u32 tgid,
				       __u32 ppid, __u32 uid, __u64 cgroup_id,
				       const char *exe, const char *pexe,
				       const char *container_id,
				       const char *container_name,
				       const char *container_image)
{
	struct telem_ident *id;

	if (!t || i >= TELEM_IDENT || !tgid)
		return;
	id = &t->idents[i];
	memset(id, 0, sizeof(*id));
	id->in_use = 1;
	id->tgid = tgid;
	id->ppid = ppid;
	id->uid = uid;
	id->cgroup_id = cgroup_id;
	if (exe)
		snprintf(id->exe, sizeof(id->exe), "%s", exe);
	if (pexe)
		snprintf(id->pexe, sizeof(id->pexe), "%s", pexe);
	if (container_id)
		snprintf(id->container_id, sizeof(id->container_id), "%s",
			 container_id);
	if (container_name)
		snprintf(id->container_name, sizeof(id->container_name), "%s",
			 container_name);
	if (container_image)
		snprintf(id->container_image, sizeof(id->container_image), "%s",
			 container_image);
}

static inline void telemetry_set_ctr_score(struct telemetry *t, unsigned i,
					   __u32 score, const char *id,
					   const char *name, const char *image)
{
	if (!t || i >= TELEM_TOP || !id || !id[0])
		return;
	memset(&t->ctr_scores[i], 0, sizeof(t->ctr_scores[i]));
	t->ctr_scores[i].in_use = 1;
	t->ctr_scores[i].score = telem_score_cap(score);
	snprintf(t->ctr_scores[i].id, sizeof(t->ctr_scores[i].id), "%s", id);
	if (name)
		snprintf(t->ctr_scores[i].name, sizeof(t->ctr_scores[i].name),
			 "%s", name);
	if (image)
		snprintf(t->ctr_scores[i].image, sizeof(t->ctr_scores[i].image),
			 "%s", image);
}

static inline const struct telem_point *telem_series_at(const struct telem_proc *p,
							__u8 age_from_oldest)
{
	__u8 idx;

	if (!p || age_from_oldest >= p->nseries)
		return NULL;
	idx = (p->head + TELEM_SERIES - p->nseries + age_from_oldest) % TELEM_SERIES;
	return &p->series[idx];
}

static inline __u16 telem_latest_max(const struct telem_proc *p)
{
	const struct telem_point *pt;

	if (!p || !p->nseries)
		return 0;
	pt = telem_series_at(p, (__u8)(p->nseries - 1));
	return pt ? pt->entropy_max_mbit : 0;
}

/* Hottest first: latest entropy_max, then magic flips, then actions. */
static inline void telem_rank(const struct telemetry *t, unsigned *order,
			      unsigned *nout)
{
	unsigned n = 0, i, a, b;

	if (!t || !order || !nout) {
		if (nout)
			*nout = 0;
		return;
	}
	for (i = 0; i < TELEM_TGIDS; i++) {
		if (t->procs[i].in_use)
			order[n++] = i;
	}
	for (a = 0; a + 1 < n; a++) {
		for (b = a + 1; b < n; b++) {
			const struct telem_proc *pa = &t->procs[order[a]];
			const struct telem_proc *pb = &t->procs[order[b]];
			int swap = 0;

			if (telem_latest_max(pb) > telem_latest_max(pa))
				swap = 1;
			else if (telem_latest_max(pb) == telem_latest_max(pa) &&
				 pb->magic_flips > pa->magic_flips)
				swap = 1;
			else if (telem_latest_max(pb) == telem_latest_max(pa) &&
				 pb->magic_flips == pa->magic_flips &&
				 pb->actions > pa->actions)
				swap = 1;
			if (swap) {
				unsigned tmp = order[a];

				order[a] = order[b];
				order[b] = tmp;
			}
		}
	}
	*nout = n;
}

static inline int telem_append(char *buf, size_t sz, size_t *used, const char *piece)
{
	size_t n;

	if (!buf || !used || !piece)
		return -1;
	n = strlen(piece);
	if (*used + n + 1 > sz)
		return -1;
	memcpy(buf + *used, piece, n);
	*used += n;
	buf[*used] = '\0';
	return 0;
}

static inline void telem_escape_label(const char *in, char *out, size_t out_sz)
{
	size_t o = 0;

	if (!out || out_sz == 0)
		return;
	if (!in)
		in = "";
	for (; *in && o + 2 < out_sz; in++) {
		unsigned char c = (unsigned char)*in;

		if (c == '\\' || c == '"') {
			if (o + 3 >= out_sz)
				break;
			out[o++] = '\\';
			out[o++] = (char)c;
		} else if (c >= 0x20 && c < 0x7f) {
			out[o++] = (char)c;
		} else {
			out[o++] = '_';
		}
	}
	out[o] = '\0';
}

static inline size_t telemetry_render_status(const struct telemetry *t, char *buf,
					     size_t sz)
{
	unsigned order[TELEM_TGIDS];
	unsigned n = 0, i, shown;
	size_t used = 0;
	char line[1536];
	char comm[ENTROPY_COMM_LEN * 2];

	if (!buf || sz == 0)
		return 0;
	buf[0] = '\0';
	if (!t)
		return 0;
	{
		__u64 now = telem_now_s();
		__u64 up = (t->start_s && now >= t->start_s) ? now - t->start_s : 0;

		snprintf(line, sizeof(line),
			 "windows=%llu high_entropy_windows=%llu canary_trips=%llu freezes_dry_run=%llu freezes_real=%llu freezes_allowlisted=%llu magic_flips=%llu warns=%llu actions=%llu proc_cache=%llu proc_live=%llu ledger=%llu rewrite=%llu rename=%llu unlink=%llu canary_ledger=%llu open=%llu read_overwrite=%llu mmap=%llu ringbuf_drops=%llu ringbuf_lag_bytes=%llu uptime_s=%llu last_update_s=%llu last_scrape_s=%llu\n",
			 (unsigned long long)t->windows,
			 (unsigned long long)t->high_entropy_windows,
			 (unsigned long long)t->canary_trips,
			 (unsigned long long)t->freezes_dry_run,
			 (unsigned long long)t->freezes_real,
			 (unsigned long long)t->freezes_allowlisted,
			 (unsigned long long)t->magic_flips,
			 (unsigned long long)t->warns, (unsigned long long)t->actions,
			 (unsigned long long)t->proc_cache_entries,
			 (unsigned long long)t->proc_cache_live,
			 (unsigned long long)t->ledger_events,
			 (unsigned long long)t->ledger_rewrites,
			 (unsigned long long)t->ledger_renames,
			 (unsigned long long)t->ledger_unlinks,
			 (unsigned long long)t->ledger_canaries,
			 (unsigned long long)t->ledger_opens,
			 (unsigned long long)t->ledger_read_overwrites,
			 (unsigned long long)t->ledger_mmaps,
			 (unsigned long long)t->ringbuf_drops,
			 (unsigned long long)t->ringbuf_lag_bytes,
			 (unsigned long long)up, (unsigned long long)t->last_update_s,
			 (unsigned long long)t->last_scrape_s);
		telem_append(buf, sz, &used, line);
	}

	telem_rank(t, order, &n);
	shown = n > TELEM_TOP ? TELEM_TOP : n;
	for (i = 0; i < shown; i++) {
		const struct telem_proc *p = &t->procs[order[i]];
		const struct telem_ident *id = NULL;
		const struct telem_point *latest;
		const struct telem_ops *ops;
		__u16 mx = telem_latest_max(p);
		__u8 s, a;
		unsigned ii;
		char exe[EG_PROC_EXE_LEN * 2];
		char pexe[EG_PROC_EXE_LEN * 2];
		char cid[96], cname[96], cimage[160];
		char match[220], allow[220], action[40];
		char ppbuf[16];
		__u32 opens = 0, reads = 0;

		for (ii = 0; ii < TELEM_IDENT; ii++) {
			if (t->idents[ii].in_use && t->idents[ii].tgid == p->tgid) {
				id = &t->idents[ii];
				break;
			}
		}
		latest = p->nseries ? telem_series_at(p, (__u8)(p->nseries - 1))
				    : NULL;
		if (latest) {
			opens = latest->opens;
			reads = latest->reads;
		}
		telem_escape_label(p->comm, comm, sizeof(comm));
		telem_escape_label(id ? id->exe : "", exe, sizeof(exe));
		telem_escape_label(id ? id->pexe : "", pexe, sizeof(pexe));
		telem_escape_label(id ? id->container_id : "", cid, sizeof(cid));
		telem_escape_label(id ? id->container_name : "", cname,
				   sizeof(cname));
		telem_escape_label(id ? id->container_image : "", cimage,
				   sizeof(cimage));
		if (id && id->ppid)
			snprintf(ppbuf, sizeof(ppbuf), "%u", id->ppid);
		else
			snprintf(ppbuf, sizeof(ppbuf), "-");
		{
			char raw_match[192], raw_allow[192];

			if (p->match_via[0] && p->match_name[0])
				snprintf(raw_match, sizeof(raw_match), "%s:%s",
					 p->match_via, p->match_name);
			else if (p->match_via[0])
				snprintf(raw_match, sizeof(raw_match), "%s",
					 p->match_via);
			else
				snprintf(raw_match, sizeof(raw_match), "-");
			if (p->allow_via[0] && p->allow_name[0])
				snprintf(raw_allow, sizeof(raw_allow), "%s:%s",
					 p->allow_via, p->allow_name);
			else if (p->allow_via[0])
				snprintf(raw_allow, sizeof(raw_allow), "%s",
					 p->allow_via);
			else
				snprintf(raw_allow, sizeof(raw_allow), "-");
			telem_escape_label(raw_match, match, sizeof(match));
			telem_escape_label(raw_allow, allow, sizeof(allow));
		}
		telem_escape_label(p->match_action[0] ? p->match_action : "-",
				   action, sizeof(action));
		snprintf(line, sizeof(line),
			 "hot tgid=%u comm=%s exe=%s ppid=%s pexe=%s uid=%u cgroup=%llu container=%s name=%s image=%s entropy_max=%u.%03u warns=%u actions=%u magic_flips=%u opens=%u reads=%u match=%s action=%s inert=%u allow=%s\n",
			 p->tgid, comm[0] ? comm : "-", exe[0] ? exe : "-", ppbuf,
			 pexe[0] ? pexe : "-", p->uid,
			 (unsigned long long)p->cgroup_id, cid[0] ? cid : "-",
			 cname[0] ? cname : "-", cimage[0] ? cimage : "-",
			 mx / 1000, mx % 1000, p->warns, p->actions, p->magic_flips,
			 opens, reads, match[0] ? match : "-",
			 action[0] ? action : "-", p->match_inert,
			 allow[0] ? allow : "-");
		if (telem_append(buf, sz, &used, line) != 0)
			break;
		ops = telem_ops_of(t, p->tgid);
		if (ops) {
			for (a = 0; a < ops->n; a++) {
				const struct telem_op *op = telem_op_at(ops, a);
				char base[TELEM_OP_BASE * 2];

				if (!op)
					continue;
				telem_escape_label(op->base, base, sizeof(base));
				snprintf(line, sizeof(line),
					 "ledger tgid=%u op=%s inode=%llu path=%s\n",
					 p->tgid, telem_op_name(op->op),
					 (unsigned long long)op->inode,
					 base[0] ? base : "-");
				if (telem_append(buf, sz, &used, line) != 0)
					break;
			}
		}
		for (s = 0; s < p->nseries; s++) {
			const struct telem_point *pt = telem_series_at(p, s);

			if (!pt)
				continue;
			snprintf(line, sizeof(line),
				 "series idx=%u tgid=%u ktime_ns=%llu entropy_max=%u.%03u entropy_mean=%u.%03u bytes=%llu writes=%u magic_flips=%u opens=%u reads=%u\n",
				 s, p->tgid, (unsigned long long)pt->ktime_ns,
				 pt->entropy_max_mbit / 1000,
				 pt->entropy_max_mbit % 1000,
				 pt->entropy_mean_mbit / 1000,
				 pt->entropy_mean_mbit % 1000,
				 (unsigned long long)pt->bytes, pt->writes,
				 pt->magic_flips, pt->opens, pt->reads);
			if (telem_append(buf, sz, &used, line) != 0)
				break;
		}
	}
	for (i = 0; i < TELEM_IDENT; i++) {
		const struct telem_ident *id = &t->idents[i];
		char exe[EG_PROC_EXE_LEN * 2];
		char pexe[EG_PROC_EXE_LEN * 2];
		char cid[96], cname[96], cimage[128];

		if (!id->in_use)
			continue;
		telem_escape_label(id->exe, exe, sizeof(exe));
		telem_escape_label(id->pexe, pexe, sizeof(pexe));
		telem_escape_label(id->container_id, cid, sizeof(cid));
		telem_escape_label(id->container_name, cname, sizeof(cname));
		telem_escape_label(id->container_image, cimage, sizeof(cimage));
		snprintf(line, sizeof(line),
			 "ident tgid=%u exe=%s ppid=%u pexe=%s uid=%u cgroup=%llu container=%s name=%s image=%s\n",
			 id->tgid, exe[0] ? exe : "-", id->ppid,
			 pexe[0] ? pexe : "-", id->uid,
			 (unsigned long long)id->cgroup_id, cid[0] ? cid : "-",
			 cname[0] ? cname : "-", cimage[0] ? cimage : "-");
		if (telem_append(buf, sz, &used, line) != 0)
			break;
	}
	for (i = 0; i < TELEM_MAGIC_EX; i++) {
		const struct telem_magic_ex *ex = &t->magic_ex[i];

		if (!ex->tgid)
			continue;
		telem_escape_label(ex->comm, comm, sizeof(comm));
		snprintf(line, sizeof(line),
			 "magic_example tgid=%u comm=%s ino=%llu from=%s to=%s\n",
			 ex->tgid, comm[0] ? comm : "-",
			 (unsigned long long)ex->ino, eg_magic_name(ex->from),
			 eg_magic_name(ex->to));
		if (telem_append(buf, sz, &used, line) != 0)
			break;
	}
	for (i = 0; i < TELEM_CTRS; i++) {
		const struct telem_ctr *c = &t->ctrs[i];
		char id[96], name[96], image[128];

		if (!c->in_use)
			continue;
		telem_escape_label(c->id, id, sizeof(id));
		telem_escape_label(c->name, name, sizeof(name));
		telem_escape_label(c->image, image, sizeof(image));
		snprintf(line, sizeof(line),
			 "container id=%s name=%s image=%s windows=%llu\n",
			 id[0] ? id : "-", name[0] ? name : "-",
			 image[0] ? image : "-",
			 (unsigned long long)c->windows);
		if (telem_append(buf, sz, &used, line) != 0)
			break;
	}
	for (i = 0; i < TELEM_TOP; i++) {
		const struct telem_ledger_top *lt = &t->ledger_top[i];

		if (!lt->in_use)
			continue;
		telem_escape_label(lt->comm, comm, sizeof(comm));
		snprintf(line, sizeof(line),
			 "ledger_top tgid=%u comm=%s ops=%u\n", lt->tgid,
			 comm[0] ? comm : "-", lt->n);
		if (telem_append(buf, sz, &used, line) != 0)
			break;
	}
	for (i = 0; i < TELEM_LEDGER_EX; i++) {
		const struct telem_ledger_ex *ex = &t->ledger_ex[i];
		const char *opn = "unknown";

		if (!ex->inode && !ex->tgid)
			continue;
		if (ex->op == 1)
			opn = "rewrite";
		else if (ex->op == 2)
			opn = "rename";
		else if (ex->op == 3)
			opn = "unlink";
		else if (ex->op == 4)
			opn = "canary";
		else if (ex->op == 5)
			opn = "open";
		else if (ex->op == 6)
			opn = "read_overwrite";
		else if (ex->op == 7)
			opn = "mmap";
		{
			char path[sizeof(ex->path) * 2];

			telem_escape_label(ex->path, path, sizeof(path));
			snprintf(line, sizeof(line),
				 "ledger_example tgid=%u op=%s inode=%llu path=\"%s\"\n",
				 ex->tgid, opn, (unsigned long long)ex->inode,
				 path[0] ? path : "-");
		}
		if (telem_append(buf, sz, &used, line) != 0)
			break;
	}
	return used;
}

static inline size_t telemetry_render_metrics(const struct telemetry *t, char *buf,
					      size_t sz)
{
	unsigned order[TELEM_TGIDS];
	unsigned n = 0, i, shown;
	size_t used = 0;
	char line[1024];
	char comm[ENTROPY_COMM_LEN * 2];

	if (!buf || sz == 0)
		return 0;
	buf[0] = '\0';
	if (!t)
		return 0;

#define TELEM_COUNTER(name, help, field)                                      \
	do {                                                                  \
		snprintf(line, sizeof(line),                                  \
			 "# HELP entropy_guard_" name " " help "\n"           \
			 "# TYPE entropy_guard_" name " counter\n"            \
			 "entropy_guard_" name " %llu\n",                     \
			 (unsigned long long)t->field);                       \
		if (telem_append(buf, sz, &used, line) != 0)                  \
			return used;                                          \
	} while (0)

	TELEM_COUNTER("windows_total", "Entropy windows retained", windows);
	TELEM_COUNTER("canary_trips_total", "Canary trips", canary_trips);
	TELEM_COUNTER("freezes_dry_run_total", "Freeze decisions not acted on",
		      freezes_dry_run);
	TELEM_COUNTER("freezes_real_total", "Freeze actions taken", freezes_real);
	TELEM_COUNTER("freezes_allowlisted_total",
		      "Action-level trips not frozen because of an allowlist",
		      freezes_allowlisted);
	TELEM_COUNTER("magic_flips_total", "Magic-type flips", magic_flips);
	TELEM_COUNTER("warns_total", "Score warn crossings", warns);
	TELEM_COUNTER("actions_total", "Score action crossings", actions);
	TELEM_COUNTER("ringbuf_drops_total",
		      "Ring buffer reserves that failed", ringbuf_drops);
	TELEM_COUNTER("high_entropy_windows_total",
		      "Windows whose entropy_max met the high-entropy threshold",
		      high_entropy_windows);
	TELEM_COUNTER("ledger_events_total", "File ledger records", ledger_events);
	TELEM_COUNTER("ledger_rewrites_total", "Ledger rewrite records",
		      ledger_rewrites);
	TELEM_COUNTER("ledger_renames_total", "Ledger rename records",
		      ledger_renames);
	TELEM_COUNTER("ledger_unlinks_total", "Ledger unlink records",
		      ledger_unlinks);
	TELEM_COUNTER("ledger_canaries_total", "Ledger canary records",
		      ledger_canaries);
	TELEM_COUNTER("ledger_opens_total", "Ledger open records", ledger_opens);
	TELEM_COUNTER("ledger_read_overwrites_total",
		      "Ledger read-then-overwrite records",
		      ledger_read_overwrites);
	TELEM_COUNTER("ledger_mmaps_total", "Ledger writable shared mmap records",
		      ledger_mmaps);
#undef TELEM_COUNTER

	snprintf(line, sizeof(line),
		 "# HELP entropy_guard_proc_cache_entries Process identity cache slots in use\n"
		 "# TYPE entropy_guard_proc_cache_entries gauge\n"
		 "entropy_guard_proc_cache_entries %llu\n"
		 "# HELP entropy_guard_proc_cache_live Process identity cache slots still running\n"
		 "# TYPE entropy_guard_proc_cache_live gauge\n"
		 "entropy_guard_proc_cache_live %llu\n",
		 (unsigned long long)t->proc_cache_entries,
		 (unsigned long long)t->proc_cache_live);
	if (telem_append(buf, sz, &used, line) != 0)
		return used;

	snprintf(line, sizeof(line),
		 "# HELP entropy_guard_ringbuf_lag_bytes Unread bytes in the entropy ring buffer\n"
		 "# TYPE entropy_guard_ringbuf_lag_bytes gauge\n"
		 "entropy_guard_ringbuf_lag_bytes %llu\n",
		 (unsigned long long)t->ringbuf_lag_bytes);
	if (telem_append(buf, sz, &used, line) != 0)
		return used;
	{
		__u64 now = telem_now_s();
		__u64 up = (t->start_s && now >= t->start_s) ? now - t->start_s : 0;

		snprintf(line, sizeof(line),
			 "# HELP entropy_guard_start_time_seconds Unix time when the daemon started\n"
			 "# TYPE entropy_guard_start_time_seconds gauge\n"
			 "entropy_guard_start_time_seconds %llu\n"
			 "# HELP entropy_guard_last_update_timestamp_seconds Unix time of the last telemetry update\n"
			 "# TYPE entropy_guard_last_update_timestamp_seconds gauge\n"
			 "entropy_guard_last_update_timestamp_seconds %llu\n"
			 "# HELP entropy_guard_metrics_last_scrape_timestamp_seconds Unix time of the last /metrics scrape\n"
			 "# TYPE entropy_guard_metrics_last_scrape_timestamp_seconds gauge\n"
			 "entropy_guard_metrics_last_scrape_timestamp_seconds %llu\n"
			 "# HELP entropy_guard_uptime_seconds Seconds since the daemon started\n"
			 "# TYPE entropy_guard_uptime_seconds gauge\n"
			 "entropy_guard_uptime_seconds %llu\n"
			 "# HELP entropy_guard_high_entropy_threshold_mbit High-entropy window threshold in millibits/byte\n"
			 "# TYPE entropy_guard_high_entropy_threshold_mbit gauge\n"
			 "entropy_guard_high_entropy_threshold_mbit %u\n",
			 (unsigned long long)t->start_s,
			 (unsigned long long)t->last_update_s,
			 (unsigned long long)t->last_scrape_s, (unsigned long long)up,
			 t->high_entropy_mbit);
		if (telem_append(buf, sz, &used, line) != 0)
			return used;
	}

	telem_rank(t, order, &n);
	shown = n > TELEM_TOP ? TELEM_TOP : n;
	for (i = 0; i < shown; i++) {
		const struct telem_proc *p = &t->procs[order[i]];
		const struct telem_point *latest =
			telem_series_at(p, p->nseries ? (__u8)(p->nseries - 1) : 0);
		__u8 s;

		telem_escape_label(p->comm, comm, sizeof(comm));
		if (!latest)
			continue;
		snprintf(line, sizeof(line),
			 "entropy_guard_tgid_entropy_max_mbit{tgid=\"%u\",comm=\"%s\"} %u\n"
			 "entropy_guard_tgid_entropy_mean_mbit{tgid=\"%u\",comm=\"%s\"} %u\n"
			 "entropy_guard_tgid_bytes{tgid=\"%u\",comm=\"%s\"} %llu\n"
			 "entropy_guard_tgid_warns_total{tgid=\"%u\",comm=\"%s\"} %u\n"
			 "entropy_guard_tgid_actions_total{tgid=\"%u\",comm=\"%s\"} %u\n"
			 "entropy_guard_tgid_magic_flips_total{tgid=\"%u\",comm=\"%s\"} %u\n",
			 p->tgid, comm, latest->entropy_max_mbit, p->tgid, comm,
			 latest->entropy_mean_mbit, p->tgid, comm,
			 (unsigned long long)latest->bytes, p->tgid, comm, p->warns,
			 p->tgid, comm, p->actions, p->tgid, comm, p->magic_flips);
		if (telem_append(buf, sz, &used, line) != 0)
			return used;
		for (s = 0; s < p->nseries; s++) {
			const struct telem_point *pt = telem_series_at(p, s);

			if (!pt)
				continue;
			snprintf(line, sizeof(line),
				 "entropy_guard_tgid_series_entropy_max_mbit{tgid=\"%u\",comm=\"%s\",idx=\"%u\"} %u\n"
				 "entropy_guard_tgid_series_opens{tgid=\"%u\",comm=\"%s\",idx=\"%u\"} %u\n"
				 "entropy_guard_tgid_series_reads{tgid=\"%u\",comm=\"%s\",idx=\"%u\"} %u\n",
				 p->tgid, comm, s, pt->entropy_max_mbit, p->tgid, comm, s,
				 pt->opens, p->tgid, comm, s, pt->reads);
			if (telem_append(buf, sz, &used, line) != 0)
				return used;
		}
	}
	for (i = 0; i < TELEM_CTRS; i++) {
		const struct telem_ctr *c = &t->ctrs[i];
		char id[96], name[96], image[160];

		if (!c->in_use)
			continue;
		telem_escape_label(c->id, id, sizeof(id));
		telem_escape_label(c->name, name, sizeof(name));
		telem_escape_label(c->image, image, sizeof(image));
		snprintf(line, sizeof(line),
			 "entropy_guard_container_windows_total{id=\"%s\",name=\"%s\",image=\"%s\"} %llu\n",
			 id, name, image, (unsigned long long)c->windows);
		if (telem_append(buf, sz, &used, line) != 0)
			return used;
	}
	snprintf(line, sizeof(line),
		 "# HELP entropy_guard_tgid_score Rolling behaviour score (0-100)\n"
		 "# TYPE entropy_guard_tgid_score gauge\n");
	if (telem_append(buf, sz, &used, line) != 0)
		return used;
	for (i = 0; i < TELEM_TOP; i++) {
		const struct telem_score *sc = &t->tgid_scores[i];

		if (!sc->in_use)
			continue;
		telem_escape_label(sc->comm, comm, sizeof(comm));
		snprintf(line, sizeof(line),
			 "entropy_guard_tgid_score{tgid=\"%u\",comm=\"%s\"} %u\n",
			 sc->tgid, comm[0] ? comm : "-", sc->score);
		if (telem_append(buf, sz, &used, line) != 0)
			return used;
	}
	snprintf(line, sizeof(line),
		 "# HELP entropy_guard_container_score Rolling container aggregate score (0-100)\n"
		 "# TYPE entropy_guard_container_score gauge\n");
	if (telem_append(buf, sz, &used, line) != 0)
		return used;
	for (i = 0; i < TELEM_TOP; i++) {
		const struct telem_ctr_score *sc = &t->ctr_scores[i];
		char id[96], name[96], image[160];

		if (!sc->in_use)
			continue;
		telem_escape_label(sc->id, id, sizeof(id));
		telem_escape_label(sc->name, name, sizeof(name));
		telem_escape_label(sc->image, image, sizeof(image));
		snprintf(line, sizeof(line),
			 "entropy_guard_container_score{id=\"%s\",name=\"%s\",image=\"%s\"} %u\n",
			 id, name, image, sc->score);
		if (telem_append(buf, sz, &used, line) != 0)
			return used;
	}
	snprintf(line, sizeof(line),
		 "# HELP entropy_guard_freezes_denied_total Freeze refusals by reason\n"
		 "# TYPE entropy_guard_freezes_denied_total counter\n");
	if (telem_append(buf, sz, &used, line) != 0)
		return used;
	for (i = 0; i < TELEM_FREEZE_WHY; i++) {
		const struct telem_why *w = &t->freeze_denied[i];
		char why[48];

		if (!w->in_use)
			continue;
		telem_escape_label(w->why, why, sizeof(why));
		snprintf(line, sizeof(line),
			 "entropy_guard_freezes_denied_total{reason=\"%s\"} %llu\n",
			 why[0] ? why : "refused", (unsigned long long)w->n);
		if (telem_append(buf, sz, &used, line) != 0)
			return used;
	}
	snprintf(line, sizeof(line),
		 "# HELP entropy_guard_ledger_tgid_ops File-ledger operations for the top tgids\n"
		 "# TYPE entropy_guard_ledger_tgid_ops gauge\n");
	if (telem_append(buf, sz, &used, line) != 0)
		return used;
	for (i = 0; i < TELEM_TOP; i++) {
		const struct telem_ledger_top *lt = &t->ledger_top[i];

		if (!lt->in_use)
			continue;
		telem_escape_label(lt->comm, comm, sizeof(comm));
		snprintf(line, sizeof(line),
			 "entropy_guard_ledger_tgid_ops{tgid=\"%u\",comm=\"%s\"} %u\n",
			 lt->tgid, comm[0] ? comm : "-", lt->n);
		if (telem_append(buf, sz, &used, line) != 0)
			return used;
	}
	return used;
}

static inline void telem_json_escape(const char *in, char *out, size_t out_sz)
{
	size_t o = 0;

	if (!out || out_sz == 0)
		return;
	if (!in)
		in = "";
	for (; *in && o + 2 < out_sz; in++) {
		unsigned char c = (unsigned char)*in;

		if (c == '\\' || c == '"') {
			if (o + 3 >= out_sz)
				break;
			out[o++] = '\\';
			out[o++] = (char)c;
		} else if (c == '\n') {
			if (o + 3 >= out_sz)
				break;
			out[o++] = '\\';
			out[o++] = 'n';
		} else if (c == '\r') {
			if (o + 3 >= out_sz)
				break;
			out[o++] = '\\';
			out[o++] = 'r';
		} else if (c == '\t') {
			if (o + 3 >= out_sz)
				break;
			out[o++] = '\\';
			out[o++] = 't';
		} else if (c < 0x20 || c == 0x7f) {
			if (o + 7 >= out_sz)
				break;
			o += (size_t)snprintf(out + o, out_sz - o, "\\u%04x", c);
		} else {
			out[o++] = (char)c;
		}
	}
	out[o] = '\0';
}

/* Structured snapshot for the loopback dashboard. /status stays the text dump. */
static inline size_t telemetry_render_json(const struct telemetry *t, char *buf,
					   size_t sz)
{
	unsigned order[TELEM_TGIDS];
	unsigned n = 0, i, shown;
	size_t used = 0;
	char line[2048];
	char comm[ENTROPY_COMM_LEN * 2];
	int first;

	if (!buf || sz == 0)
		return 0;
	buf[0] = '\0';
	if (!t)
		return 0;
	{
		__u64 now = telem_now_s();
		__u64 up = (t->start_s && now >= t->start_s) ? now - t->start_s : 0;

		snprintf(line, sizeof(line),
			 "{\"windows\":%llu,\"high_entropy_windows\":%llu,\"canary_trips\":%llu,"
			 "\"freezes_dry_run\":%llu,\"freezes_real\":%llu,\"freezes_allowlisted\":%llu,"
			 "\"magic_flips\":%llu,\"warns\":%llu,\"actions\":%llu,"
			 "\"proc_cache\":%llu,\"proc_live\":%llu,\"ledger\":%llu,"
			 "\"rewrite\":%llu,\"rename\":%llu,\"unlink\":%llu,\"canary_ledger\":%llu,"
			 "\"open\":%llu,\"read_overwrite\":%llu,\"mmap\":%llu,"
			 "\"ringbuf_drops\":%llu,\"ringbuf_lag_bytes\":%llu,"
			 "\"uptime_s\":%llu,\"last_update_s\":%llu,\"last_scrape_s\":%llu",
			 (unsigned long long)t->windows,
			 (unsigned long long)t->high_entropy_windows,
			 (unsigned long long)t->canary_trips,
			 (unsigned long long)t->freezes_dry_run,
			 (unsigned long long)t->freezes_real,
			 (unsigned long long)t->freezes_allowlisted,
			 (unsigned long long)t->magic_flips,
			 (unsigned long long)t->warns, (unsigned long long)t->actions,
			 (unsigned long long)t->proc_cache_entries,
			 (unsigned long long)t->proc_cache_live,
			 (unsigned long long)t->ledger_events,
			 (unsigned long long)t->ledger_rewrites,
			 (unsigned long long)t->ledger_renames,
			 (unsigned long long)t->ledger_unlinks,
			 (unsigned long long)t->ledger_canaries,
			 (unsigned long long)t->ledger_opens,
			 (unsigned long long)t->ledger_read_overwrites,
			 (unsigned long long)t->ledger_mmaps,
			 (unsigned long long)t->ringbuf_drops,
			 (unsigned long long)t->ringbuf_lag_bytes,
			 (unsigned long long)up, (unsigned long long)t->last_update_s,
			 (unsigned long long)t->last_scrape_s);
		if (telem_append(buf, sz, &used, line) != 0)
			return used;
	}

	if (telem_append(buf, sz, &used, ",\"hot\":[") != 0)
		return used;
	telem_rank(t, order, &n);
	shown = n > TELEM_TOP ? TELEM_TOP : n;
	first = 1;
	for (i = 0; i < shown; i++) {
		const struct telem_proc *p = &t->procs[order[i]];
		__u16 mx = telem_latest_max(p);

		const struct telem_ident *id = NULL;
		const struct telem_point *latest;
		const struct telem_ops *ops;
		unsigned ii;
		__u8 a;
		int led_first = 1;
		char exe[EG_PROC_EXE_LEN * 2], pexe[EG_PROC_EXE_LEN * 2];
		char cid[128], cname[128], cimage[192];
		char match[160], allow[192], action[40];
		__u32 opens = 0, reads = 0, ppid = 0;

		for (ii = 0; ii < TELEM_IDENT; ii++) {
			if (t->idents[ii].in_use && t->idents[ii].tgid == p->tgid) {
				id = &t->idents[ii];
				break;
			}
		}
		latest = p->nseries ? telem_series_at(p, (__u8)(p->nseries - 1))
				    : NULL;
		if (latest) {
			opens = latest->opens;
			reads = latest->reads;
		}
		if (id)
			ppid = id->ppid;
		telem_json_escape(p->comm, comm, sizeof(comm));
		telem_json_escape(id ? id->exe : "", exe, sizeof(exe));
		telem_json_escape(id ? id->pexe : "", pexe, sizeof(pexe));
		telem_json_escape(id ? id->container_id : "", cid, sizeof(cid));
		telem_json_escape(id ? id->container_name : "", cname, sizeof(cname));
		telem_json_escape(id ? id->container_image : "", cimage, sizeof(cimage));
		telem_json_escape(p->match_action, action, sizeof(action));
		{
			char raw[192];

			if (p->match_via[0] && p->match_name[0])
				snprintf(raw, sizeof(raw), "%s:%s", p->match_via,
					 p->match_name);
			else if (p->match_via[0])
				snprintf(raw, sizeof(raw), "%s", p->match_via);
			else
				raw[0] = '\0';
			telem_json_escape(raw, match, sizeof(match));
			if (p->allow_via[0] && p->allow_name[0])
				snprintf(raw, sizeof(raw), "%s:%s", p->allow_via,
					 p->allow_name);
			else if (p->allow_via[0])
				snprintf(raw, sizeof(raw), "%s", p->allow_via);
			else
				raw[0] = '\0';
			telem_json_escape(raw, allow, sizeof(allow));
		}
		snprintf(line, sizeof(line),
			 "%s{\"tgid\":%u,\"comm\":\"%s\",\"exe\":\"%s\",\"ppid\":%u,\"pexe\":\"%s\","
			 "\"uid\":%u,\"cgroup\":%llu,\"container\":\"%s\",\"name\":\"%s\",\"image\":\"%s\","
			 "\"entropy_max_mbit\":%u,\"warns\":%u,\"actions\":%u,\"magic_flips\":%u,"
			 "\"opens\":%u,\"reads\":%u,\"match\":\"%s\",\"action\":\"%s\",\"inert\":%u,"
			 "\"allow\":\"%s\",\"ledger\":[",
			 first ? "" : ",", p->tgid, comm, exe, ppid, pexe, p->uid,
			 (unsigned long long)p->cgroup_id, cid, cname, cimage, mx,
			 p->warns, p->actions, p->magic_flips, opens, reads, match,
			 action, p->match_inert, allow);
		if (telem_append(buf, sz, &used, line) != 0)
			return used;
		ops = telem_ops_of(t, p->tgid);
		if (ops) {
			for (a = 0; a < ops->n; a++) {
				const struct telem_op *op = telem_op_at(ops, a);
				char base[TELEM_OP_BASE * 2];

				if (!op)
					continue;
				telem_json_escape(op->base, base, sizeof(base));
				snprintf(line, sizeof(line),
					 "%s{\"op\":\"%s\",\"inode\":%llu,\"path\":\"%s\"}",
					 led_first ? "" : ",", telem_op_name(op->op),
					 (unsigned long long)op->inode, base);
				if (telem_append(buf, sz, &used, line) != 0)
					return used;
				led_first = 0;
			}
		}
		if (telem_append(buf, sz, &used, "]}") != 0)
			return used;
		first = 0;
	}
	if (telem_append(buf, sz, &used, "],\"ident\":[") != 0)
		return used;
	first = 1;
	for (i = 0; i < TELEM_IDENT; i++) {
		const struct telem_ident *id = &t->idents[i];
		char exe[EG_PROC_EXE_LEN * 2];
		char pexe[EG_PROC_EXE_LEN * 2];
		char cid[128], cname[128], cimage[192];

		if (!id->in_use)
			continue;
		telem_json_escape(id->exe, exe, sizeof(exe));
		telem_json_escape(id->pexe, pexe, sizeof(pexe));
		telem_json_escape(id->container_id, cid, sizeof(cid));
		telem_json_escape(id->container_name, cname, sizeof(cname));
		telem_json_escape(id->container_image, cimage, sizeof(cimage));
		snprintf(line, sizeof(line),
			 "%s{\"tgid\":%u,\"exe\":\"%s\",\"ppid\":%u,\"pexe\":\"%s\",\"uid\":%u,\"cgroup\":%llu,"
			 "\"container\":\"%s\",\"name\":\"%s\",\"image\":\"%s\"}",
			 first ? "" : ",", id->tgid, exe, id->ppid, pexe, id->uid,
			 (unsigned long long)id->cgroup_id, cid, cname, cimage);
		if (telem_append(buf, sz, &used, line) != 0)
			return used;
		first = 0;
	}
	if (telem_append(buf, sz, &used, "],\"ledger_top\":[") != 0)
		return used;
	first = 1;
	for (i = 0; i < TELEM_TOP; i++) {
		const struct telem_ledger_top *lt = &t->ledger_top[i];

		if (!lt->in_use)
			continue;
		telem_json_escape(lt->comm, comm, sizeof(comm));
		snprintf(line, sizeof(line),
			 "%s{\"tgid\":%u,\"comm\":\"%s\",\"ops\":%u}",
			 first ? "" : ",", lt->tgid, comm, lt->n);
		if (telem_append(buf, sz, &used, line) != 0)
			return used;
		first = 0;
	}
	if (telem_append(buf, sz, &used, "],\"ledger_ex\":[") != 0)
		return used;
	first = 1;
	for (i = 0; i < TELEM_LEDGER_EX; i++) {
		const struct telem_ledger_ex *ex = &t->ledger_ex[i];
		const char *opn = "unknown";
		char path[sizeof(ex->path) * 2];

		if (!ex->inode && !ex->tgid)
			continue;
		if (ex->op == 1)
			opn = "rewrite";
		else if (ex->op == 2)
			opn = "rename";
		else if (ex->op == 3)
			opn = "unlink";
		else if (ex->op == 4)
			opn = "canary";
		else if (ex->op == 5)
			opn = "open";
		else if (ex->op == 6)
			opn = "read_overwrite";
		else if (ex->op == 7)
			opn = "mmap";
		telem_json_escape(ex->path, path, sizeof(path));
		snprintf(line, sizeof(line),
			 "%s{\"tgid\":%u,\"op\":\"%s\",\"inode\":%llu,\"dev\":%u,\"path\":\"%s\"}",
			 first ? "" : ",", ex->tgid, opn,
			 (unsigned long long)ex->inode, ex->dev, path);
		if (telem_append(buf, sz, &used, line) != 0)
			return used;
		first = 0;
	}
	if (telem_append(buf, sz, &used, "],\"magic\":[") != 0)
		return used;
	first = 1;
	for (i = 0; i < TELEM_MAGIC_EX; i++) {
		const struct telem_magic_ex *ex = &t->magic_ex[i];

		if (!ex->tgid)
			continue;
		telem_json_escape(ex->comm, comm, sizeof(comm));
		snprintf(line, sizeof(line),
			 "%s{\"tgid\":%u,\"comm\":\"%s\",\"ino\":%llu,\"from\":\"%s\",\"to\":\"%s\"}",
			 first ? "" : ",", ex->tgid, comm,
			 (unsigned long long)ex->ino, eg_magic_name(ex->from),
			 eg_magic_name(ex->to));
		if (telem_append(buf, sz, &used, line) != 0)
			return used;
		first = 0;
	}
	if (telem_append(buf, sz, &used, "],\"containers\":[") != 0)
		return used;
	first = 1;
	for (i = 0; i < TELEM_CTRS; i++) {
		const struct telem_ctr *c = &t->ctrs[i];
		char id[128], name[128], image[192];

		if (!c->in_use)
			continue;
		telem_json_escape(c->id, id, sizeof(id));
		telem_json_escape(c->name, name, sizeof(name));
		telem_json_escape(c->image, image, sizeof(image));
		snprintf(line, sizeof(line),
			 "%s{\"id\":\"%s\",\"name\":\"%s\",\"image\":\"%s\",\"windows\":%llu}",
			 first ? "" : ",", id, name, image,
			 (unsigned long long)c->windows);
		if (telem_append(buf, sz, &used, line) != 0)
			return used;
		first = 0;
	}
	(void)telem_append(buf, sz, &used, "]}\n");
	return used;
}

#endif /* ENTROPY_GUARD_TELEMETRY_H */
