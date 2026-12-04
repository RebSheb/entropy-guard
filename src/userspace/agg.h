/* SPDX-License-Identifier: Dual BSD/GPL
 *
 * Rolling score for a group of tgids that would each stay under warn:
 * one writer per file, same container cgroup, or the same parent/session.
 * Userspace only.
 *
 * Copyright (c) 2026. All rights reserved. Personal project; not open source.
 */

#ifndef ENTROPY_GUARD_AGG_H
#define ENTROPY_GUARD_AGG_H

#include "cgroup_path.h"
#include "score.h"

#define AGG_SLOTS 32
#define AGG_MEMBERS 24
#define AGG_MEMBERS_FMT 192

enum agg_kind {
	AGG_KIND_NONE = 0,
	AGG_KIND_CONTAINER = 1,
	AGG_KIND_PARENT = 2,
	AGG_KIND_PGRP = 3,
};

struct agg_score {
	__u64 key; /* cgroup_id, parent tgid, or pgrp */
	__u32 score;
	__u32 last_delta;
	__u32 last_sigs;
	__u32 peak;
	__u64 last_ns;
	__u32 members[AGG_MEMBERS];
	__u8 n_members;
	__u8 kind;
	__u8 in_use;
	__u8 warned;
	__u8 actioned;
	__u8 entropy_seen;
	__u8 canary_seen;
	__u8 _pad;
	char label[EG_CG_ID_LEN]; /* container id, or empty */
	char cgroup_path[EG_CG_PATH_LEN];
};

struct agg_table {
	struct agg_score slots[AGG_SLOTS];
};

static inline void agg_table_init(struct agg_table *t)
{
	if (t)
		memset(t, 0, sizeof(*t));
}

static inline const char *agg_kind_name(unsigned kind)
{
	switch (kind) {
	case AGG_KIND_CONTAINER:
		return "container";
	case AGG_KIND_PARENT:
		return "parent";
	case AGG_KIND_PGRP:
		return "pgrp";
	default:
		return "none";
	}
}

static inline struct agg_score *agg_lookup(struct agg_table *t, unsigned kind,
					   __u64 key)
{
	unsigned i;

	if (!t || !kind || !key)
		return NULL;
	for (i = 0; i < AGG_SLOTS; i++) {
		if (t->slots[i].in_use && t->slots[i].kind == kind &&
		    t->slots[i].key == key)
			return &t->slots[i];
	}
	return NULL;
}

static inline struct agg_score *agg_get(struct agg_table *t, unsigned kind,
					__u64 key)
{
	unsigned i, victim;
	__u32 best;

	if (!t || !kind || !key)
		return NULL;
	for (i = 0; i < AGG_SLOTS; i++) {
		if (t->slots[i].in_use && t->slots[i].kind == kind &&
		    t->slots[i].key == key)
			return &t->slots[i];
	}
	for (i = 0; i < AGG_SLOTS; i++) {
		if (!t->slots[i].in_use) {
			memset(&t->slots[i], 0, sizeof(t->slots[i]));
			t->slots[i].in_use = 1;
			t->slots[i].kind = (__u8)kind;
			t->slots[i].key = key;
			return &t->slots[i];
		}
	}
	victim = 0;
	best = t->slots[0].score;
	for (i = 1; i < AGG_SLOTS; i++) {
		if (t->slots[i].score < best ||
		    (t->slots[i].score == best &&
		     t->slots[i].last_ns < t->slots[victim].last_ns)) {
			best = t->slots[i].score;
			victim = i;
		}
	}
	memset(&t->slots[victim], 0, sizeof(t->slots[victim]));
	t->slots[victim].in_use = 1;
	t->slots[victim].kind = (__u8)kind;
	t->slots[victim].key = key;
	return &t->slots[victim];
}

static inline void agg_note_member(struct agg_score *a, __u32 tgid)
{
	unsigned i;

	if (!a || !tgid)
		return;
	for (i = 0; i < a->n_members; i++) {
		if (a->members[i] == tgid)
			return;
	}
	if (a->n_members >= AGG_MEMBERS)
		return;
	a->members[a->n_members++] = tgid;
}

static inline void agg_members_format(const struct agg_score *a, char *buf,
				      size_t buf_sz)
{
	unsigned i;
	size_t o = 0;

	if (!buf || buf_sz == 0)
		return;
	buf[0] = '\0';
	if (!a)
		return;
	for (i = 0; i < a->n_members; i++) {
		int n = snprintf(buf + o, buf_sz - o, "%s%u", i ? "," : "",
				 a->members[i]);

		if (n < 0 || (size_t)n >= buf_sz - o)
			break;
		o += (size_t)n;
	}
}

static inline void agg_add(struct agg_score *a, const struct score_cfg *cfg,
			   __u32 delta, __u32 sigs, __u64 now_ns, __u32 tgid)
{
	if (!a || !cfg)
		return;
	if (!a->last_ns) {
		a->last_ns = now_ns;
	} else if (now_ns > a->last_ns) {
		unsigned steps, i;

		if (cfg->decay_den) {
			steps = (unsigned)((now_ns - a->last_ns) / SCORE_NS_PER_DECAY);
			if (steps > 8)
				steps = 8;
			for (i = 0; i < steps; i++)
				a->score = (a->score * cfg->decay_num) / cfg->decay_den;
			if (steps)
				a->last_ns += (__u64)steps * SCORE_NS_PER_DECAY;
		}
		if (now_ns > a->last_ns)
			a->last_ns = now_ns;
	}
	a->last_delta = delta;
	a->last_sigs = sigs;
	a->score += delta;
	if (a->score > 100000)
		a->score = 100000;
	if (a->score > a->peak)
		a->peak = a->score;
	if (sigs & (SCORE_SIG_ENTROPY_MAX | SCORE_SIG_ENTROPY_MEAN |
		    SCORE_SIG_ESCALATED))
		a->entropy_seen = 1;
	if (sigs & SCORE_SIG_CANARY)
		a->canary_seen = 1;
	agg_note_member(a, tgid);
	if (a->score < cfg->warn)
		a->warned = 0;
	if (a->score < cfg->action / 2)
		a->actioned = 0;
}

static inline enum score_level agg_level_for(const struct agg_score *a,
					    const struct score_cfg *cfg)
{
	enum score_level lvl;

	if (!a || !cfg)
		return SCORE_LEVEL_NONE;
	lvl = score_level_of(a->score, cfg);
	if (lvl == SCORE_LEVEL_ACTION && !a->entropy_seen && !a->canary_seen) {
		if (a->score >= cfg->warn)
			return SCORE_LEVEL_WARN;
		return SCORE_LEVEL_NONE;
	}
	return lvl;
}

#endif /* ENTROPY_GUARD_AGG_H */
