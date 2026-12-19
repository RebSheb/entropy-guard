/* SPDX-License-Identifier: Dual BSD/GPL
 *
 * Userspace behaviour score: fold entropy windows + LSM events into a
 * per-tgid rolling integer. Nothing here runs in eBPF.
 *
 * Copyright (c) 2026. All rights reserved. Personal project; not open source.
 */

#ifndef ENTROPY_GUARD_SCORE_H
#define ENTROPY_GUARD_SCORE_H

#include <string.h>

#include "entropy.h"
#include "lsm.h"

#define SCORE_SLOTS 64
#define SCORE_HOT_TTL 3
#define SCORE_NS_PER_DECAY 1000000000ULL

#define SCORE_SIG_ENTROPY_MAX (1u << 0)
#define SCORE_SIG_ENTROPY_MEAN (1u << 1)
#define SCORE_SIG_WRITE_RATE (1u << 2)
#define SCORE_SIG_INODE_RATE (1u << 3)
#define SCORE_SIG_REWRITE (1u << 4)
#define SCORE_SIG_RENAME (1u << 5)
#define SCORE_SIG_RENAME_EXT (1u << 6)
#define SCORE_SIG_UNLINK (1u << 7)
#define SCORE_SIG_UNLINK_HOT (1u << 8)
#define SCORE_SIG_CANARY (1u << 9)
#define SCORE_SIG_ESCALATED (1u << 10)
#define SCORE_SIG_MAGIC (1u << 11)
#define SCORE_SIG_READ_OVERWRITE (1u << 12)
#define SCORE_SIG_MMAP (1u << 13)

enum score_level {
	SCORE_LEVEL_NONE = 0,
	SCORE_LEVEL_WARN = 1,
	SCORE_LEVEL_ACTION = 2,
};

struct score_cfg {
	__u32 warn; /* emit warn when rolling score crosses this */
	__u32 action; /* freeze/deny candidate when rolling score crosses this */
	__u32 w_entropy; /* both max and mean above thresholds */
	__u32 w_entropy_max_only; /* max high but mean not */
	__u32 w_write_rate;
	__u32 w_inode_rate;
	__u32 w_rewrite;
	__u32 w_rename;
	__u32 w_rename_ext;
	__u32 w_unlink;
	__u32 w_unlink_hot;
	__u32 w_canary;
	__u32 w_magic; /* per flip, capped at 3 flips in one window */
	__u32 w_read_overwrite;
	__u32 w_mmap;
	__u16 entropy_max_mbit;
	__u16 entropy_mean_mbit;
	__u32 writes_hot;
	__u32 inodes_hot;
	__u32 decay_num; /* score = score * num / den once per ~1s idle */
	__u32 decay_den;
};

struct tgid_score {
	__u32 tgid;
	__u32 uid;
	__u32 score;
	__u32 last_delta;
	__u32 last_sigs;
	__u32 peak;
	__u64 last_ns; /* bpf/monotonic ktime; decay never moves this backward */
	__u64 window_ktime; /* last window ktime_ns whose points are in score */
	__u32 window_pts;
	__u32 hot_ttl;
	__u64 start_ticks; /* /proc stat starttime; 0 if not yet known */
	char comm[ENTROPY_COMM_LEN];
	__u8 in_use;
	__u8 warned;
	__u8 actioned;
	__u8 frozen;
	__u8 nofreeze; /* allowlist: score, never SIGSTOP / deny */
	__u8 have_window;
	__u8 entropy_seen; /* a window carried an entropy signal */
	__u8 canary_seen;
	__u8 quiet_meta; /* unused; comm and image are not scoring exemptions */
	__u64 cgroup_id;
	__u32 ppid;
	__u32 pgrp;
};

struct score_table {
	struct tgid_score slots[SCORE_SLOTS];
};

static inline struct score_cfg score_cfg_default(void)
{
	struct score_cfg c;

	memset(&c, 0, sizeof(c));
	c.warn = 40;
	c.action = 80;
	c.w_entropy = 30;
	c.w_entropy_max_only = 12;
	c.w_write_rate = 15;
	c.w_inode_rate = 15;
	c.w_rewrite = 6;
	c.w_rename = 4;
	c.w_rename_ext = 18;
	c.w_unlink = 8;
	c.w_unlink_hot = 22;
	c.w_canary = 1000;
	c.w_magic = 25;
	c.w_read_overwrite = 12;
	c.w_mmap = 6;
	c.entropy_max_mbit = 7000; /* 7.000 bits/byte */
	c.entropy_mean_mbit = 5500;
	c.writes_hot = 8;
	c.inodes_hot = 4;
	c.decay_num = 3;
	c.decay_den = 4;
	return c;
}

/* Last '.' suffix; empty if none. Hidden files ".foo" have suffix "foo". */
static inline const char *score_ext(const char *name)
{
	const char *dot = NULL;
	const char *p;

	if (!name || !name[0])
		return "";
	for (p = name; *p; p++) {
		if (*p == '.')
			dot = p + 1;
	}
	if (!dot || !dot[0])
		return "";
	return dot;
}

static inline int score_ext_changed(const char *old_name, const char *new_name)
{
	const char *a = score_ext(old_name);
	const char *b = score_ext(new_name);

	if (!new_name || !new_name[0])
		return 0;
	if (!old_name || !old_name[0])
		return 0;
	return strcmp(a, b) != 0;
}

static inline void score_table_init(struct score_table *t)
{
	if (t)
		memset(t, 0, sizeof(*t));
}

static inline void score_copy_comm(char *dst, const char *src, size_t dst_sz)
{
	size_t n;

	if (!dst || dst_sz == 0)
		return;
	if (!src) {
		dst[0] = '\0';
		return;
	}
	n = dst_sz - 1;
	memcpy(dst, src, n);
	dst[n] = '\0';
}

static inline struct tgid_score *score_lookup(struct score_table *t, __u32 tgid)
{
	unsigned i;

	if (!t || tgid == 0)
		return NULL;
	for (i = 0; i < SCORE_SLOTS; i++) {
		if (t->slots[i].in_use && t->slots[i].tgid == tgid)
			return &t->slots[i];
	}
	return NULL;
}

static inline struct tgid_score *score_get(struct score_table *t, __u32 tgid)
{
	unsigned i, victim;
	__u32 best;

	if (!t || tgid == 0)
		return NULL;
	for (i = 0; i < SCORE_SLOTS; i++) {
		if (t->slots[i].in_use && t->slots[i].tgid == tgid)
			return &t->slots[i];
	}
	for (i = 0; i < SCORE_SLOTS; i++) {
		if (!t->slots[i].in_use) {
			memset(&t->slots[i], 0, sizeof(t->slots[i]));
			t->slots[i].in_use = 1;
			t->slots[i].tgid = tgid;
			return &t->slots[i];
		}
	}
	victim = 0;
	best = t->slots[0].score;
	for (i = 1; i < SCORE_SLOTS; i++) {
		if (t->slots[i].score < best ||
		    (t->slots[i].score == best &&
		     t->slots[i].last_ns < t->slots[victim].last_ns)) {
			best = t->slots[i].score;
			victim = i;
		}
	}
	memset(&t->slots[victim], 0, sizeof(t->slots[victim]));
	t->slots[victim].in_use = 1;
	t->slots[victim].tgid = tgid;
	return &t->slots[victim];
}

static inline void score_decay(struct tgid_score *s, const struct score_cfg *cfg,
			       __u64 now_ns)
{
	unsigned steps, i;

	if (!s || !cfg || !cfg->decay_den)
		return;
	if (!s->last_ns) {
		s->last_ns = now_ns;
		return;
	}
	if (now_ns <= s->last_ns)
		return;
	steps = (unsigned)((now_ns - s->last_ns) / SCORE_NS_PER_DECAY);
	if (steps > 8)
		steps = 8;
	for (i = 0; i < steps; i++) {
		s->score = (s->score * cfg->decay_num) / cfg->decay_den;
		if (s->hot_ttl)
			s->hot_ttl--;
	}
	if (steps)
		s->last_ns += (__u64)steps * SCORE_NS_PER_DECAY;
}

static inline enum score_level score_level_of(__u32 score,
					      const struct score_cfg *cfg)
{
	if (!cfg)
		return SCORE_LEVEL_NONE;
	if (score >= cfg->action)
		return SCORE_LEVEL_ACTION;
	if (score >= cfg->warn)
		return SCORE_LEVEL_WARN;
	return SCORE_LEVEL_NONE;
}

/* Action requires an entropy sample or a canary. Metadata alone stays at warn. */
static inline enum score_level score_level_for(const struct tgid_score *s,
					      const struct score_cfg *cfg)
{
	enum score_level lvl;

	if (!s || !cfg)
		return SCORE_LEVEL_NONE;
	lvl = score_level_of(s->score, cfg);
	if (lvl == SCORE_LEVEL_ACTION && !s->entropy_seen && !s->canary_seen) {
		if (s->score >= cfg->warn)
			return SCORE_LEVEL_WARN;
		return SCORE_LEVEL_NONE;
	}
	return lvl;
}

static inline void score_note_sigs(struct tgid_score *s, __u32 sigs)
{
	if (!s)
		return;
	if (sigs & (SCORE_SIG_ENTROPY_MAX | SCORE_SIG_ENTROPY_MEAN |
		    SCORE_SIG_ESCALATED))
		s->entropy_seen = 1;
	if (sigs & SCORE_SIG_CANARY)
		s->canary_seen = 1;
}

static inline void score_add(struct tgid_score *s, const struct score_cfg *cfg,
			     __u32 delta, __u32 sigs, __u64 now_ns, __u32 uid,
			     const char *comm)
{
	if (!s || !cfg)
		return;
	/* One clock: event ktime (bpf_ktime / CLOCK_MONOTONIC). A late or
	 * zero timestamp must not rewind the decay base. */
	if (!s->last_ns) {
		s->last_ns = now_ns;
	} else if (now_ns > s->last_ns) {
		score_decay(s, cfg, now_ns);
		s->last_ns = now_ns;
	}
	s->last_delta = delta;
	s->last_sigs = sigs;
	s->score += delta;
	if (s->score > 100000)
		s->score = 100000;
	if (s->score > s->peak)
		s->peak = s->score;
	s->uid = uid;
	if (comm && comm[0])
		score_copy_comm(s->comm, comm, sizeof(s->comm));
	score_note_sigs(s, sigs);
	if (s->score < cfg->warn)
		s->warned = 0;
	if (s->score < cfg->action / 2)
		s->actioned = 0;
}

/* Window points for (tgid, ktime) replace a previous emit of that window
 * instead of being added again. Escalate re-emits share ktime_ns.
 */
static inline void score_apply_window(struct tgid_score *s,
				      const struct score_cfg *cfg, __u32 pts,
				      __u32 sigs, __u64 ktime, __u32 uid,
				      const char *comm)
{
	int replace;

	if (!s || !cfg)
		return;
	replace = s->have_window && ktime && s->window_ktime == ktime;
	if (replace) {
		if (s->score >= s->window_pts)
			s->score -= s->window_pts;
		else
			s->score = 0;
	} else if (!s->last_ns) {
		s->last_ns = ktime;
	} else if (ktime > s->last_ns) {
		score_decay(s, cfg, ktime);
		s->last_ns = ktime;
	}
	s->last_delta = pts;
	s->last_sigs = sigs;
	s->score += pts;
	if (s->score > 100000)
		s->score = 100000;
	if (s->score > s->peak)
		s->peak = s->score;
	s->uid = uid;
	if (comm && comm[0])
		score_copy_comm(s->comm, comm, sizeof(s->comm));
	s->window_ktime = ktime;
	s->window_pts = pts;
	s->have_window = 1;
	score_note_sigs(s, sigs);
	if (s->score < cfg->warn)
		s->warned = 0;
	if (s->score < cfg->action / 2)
		s->actioned = 0;
}

static inline void score_forget(struct score_table *t, __u32 tgid)
{
	struct tgid_score *s = score_lookup(t, tgid);

	if (s)
		memset(s, 0, sizeof(*s));
}

static inline __u32 score_from_window(const struct entropy_event *e,
				      const struct score_cfg *cfg, __u32 *sigs_out)
{
	__u32 sigs = 0;
	__u32 pts = 0;
	int max_hot, mean_hot;

	if (!e || !cfg) {
		if (sigs_out)
			*sigs_out = 0;
		return 0;
	}

	max_hot = e->samples && e->entropy_max_mbit >= cfg->entropy_max_mbit;
	mean_hot = e->samples && e->entropy_mean_mbit >= cfg->entropy_mean_mbit;
	if (max_hot)
		sigs |= SCORE_SIG_ENTROPY_MAX;
	if (mean_hot)
		sigs |= SCORE_SIG_ENTROPY_MEAN;
	if (max_hot && mean_hot)
		pts += cfg->w_entropy;
	else if (max_hot)
		pts += cfg->w_entropy_max_only;

	if (e->writes >= cfg->writes_hot) {
		sigs |= SCORE_SIG_WRITE_RATE;
		/* Write rate without entropy is a bulk copier, not encryption.
		 * Keep a quarter of the weight so the signal is visible. */
		if (max_hot || mean_hot)
			pts += cfg->w_write_rate;
		else
			pts += cfg->w_write_rate / 4;
	}
	if (e->unique_inodes >= cfg->inodes_hot) {
		sigs |= SCORE_SIG_INODE_RATE;
		if (max_hot || mean_hot)
			pts += cfg->w_inode_rate;
		else
			pts += cfg->w_inode_rate / 4;
	}
	if (e->escalated) {
		sigs |= SCORE_SIG_ESCALATED;
		if (!max_hot && !mean_hot)
			pts += cfg->w_entropy_max_only;
	}
	if (e->magic_flips && cfg->w_magic) {
		__u32 n = e->magic_flips;

		sigs |= SCORE_SIG_MAGIC;
		if (n > 3)
			n = 3;
		pts += cfg->w_magic * n;
	}

	if (sigs_out)
		*sigs_out = sigs;
	return pts;
}

static inline __u32 score_from_lsm(const struct lsm_event *e,
				   const struct tgid_score *prior,
				   const struct score_cfg *cfg, __u32 *sigs_out)
{
	__u32 sigs = 0;
	__u32 pts = 0;
	int hot;

	if (!e || !cfg) {
		if (sigs_out)
			*sigs_out = 0;
		return 0;
	}
	hot = prior && prior->hot_ttl > 0;
	/* Rename, unlink, and rewrite do not score until entropy was seen.
	 * Process name and container name are not exemptions. */
	if (e->op == LSM_OP_INODE_RENAME || e->op == LSM_OP_INODE_UNLINK) {
		if (!prior || !prior->entropy_seen) {
			if (sigs_out)
				*sigs_out = 0;
			return 0;
		}
	} else if (e->op == LSM_OP_FILE_PERMISSION ||
		   e->op == LSM_OP_READ_OVERWRITE || e->op == LSM_OP_MMAP_FILE) {
		if (!prior || !prior->entropy_seen) {
			if (sigs_out)
				*sigs_out = 0;
			return 0;
		}
	}

	if (e->op == LSM_OP_FILE_PERMISSION) {
		sigs |= SCORE_SIG_REWRITE;
		pts += cfg->w_rewrite;
	} else if (e->op == LSM_OP_READ_OVERWRITE) {
		sigs |= SCORE_SIG_READ_OVERWRITE;
		pts += cfg->w_read_overwrite;
	} else if (e->op == LSM_OP_MMAP_FILE) {
		sigs |= SCORE_SIG_MMAP;
		pts += cfg->w_mmap;
	} else if (e->op == LSM_OP_INODE_RENAME) {
		if (score_ext_changed(e->name, e->name2)) {
			sigs |= SCORE_SIG_RENAME_EXT;
			pts += cfg->w_rename_ext;
		} else {
			sigs |= SCORE_SIG_RENAME;
			pts += cfg->w_rename;
		}
	} else if (e->op == LSM_OP_INODE_UNLINK) {
		if (hot) {
			sigs |= SCORE_SIG_UNLINK_HOT;
			pts += cfg->w_unlink_hot;
		} else {
			sigs |= SCORE_SIG_UNLINK;
			pts += cfg->w_unlink;
		}
	}

	if (sigs_out)
		*sigs_out = sigs;
	return pts;
}

static inline const char *score_level_name(enum score_level lvl)
{
	switch (lvl) {
	case SCORE_LEVEL_WARN:
		return "warn";
	case SCORE_LEVEL_ACTION:
		return "action";
	default:
		return "none";
	}
}

/* Append contributing signal names into buf (comma-separated). */
static inline void score_sigs_format(__u32 sigs, char *buf, size_t buf_sz)
{
	static const struct {
		__u32 bit;
		const char *name;
	} tab[] = {
		{ SCORE_SIG_ENTROPY_MAX, "entropy_max" },
		{ SCORE_SIG_ENTROPY_MEAN, "entropy_mean" },
		{ SCORE_SIG_WRITE_RATE, "write_rate" },
		{ SCORE_SIG_INODE_RATE, "inode_rate" },
		{ SCORE_SIG_REWRITE, "rewrite" },
		{ SCORE_SIG_RENAME, "rename" },
		{ SCORE_SIG_RENAME_EXT, "rename_ext" },
		{ SCORE_SIG_UNLINK, "unlink" },
		{ SCORE_SIG_UNLINK_HOT, "unlink_after_entropy" },
		{ SCORE_SIG_CANARY, "canary" },
		{ SCORE_SIG_ESCALATED, "escalated" },
		{ SCORE_SIG_MAGIC, "magic" },
		{ SCORE_SIG_READ_OVERWRITE, "read_overwrite" },
		{ SCORE_SIG_MMAP, "mmap" },
	};
	size_t o = 0;
	unsigned i;
	int first = 1;

	if (!buf || buf_sz == 0)
		return;
	buf[0] = '\0';
	for (i = 0; i < sizeof(tab) / sizeof(tab[0]); i++) {
		size_t n;

		if (!(sigs & tab[i].bit))
			continue;
		n = strlen(tab[i].name);
		if (!first)
			n += 1;
		if (o + n + 1 >= buf_sz)
			break;
		if (!first)
			buf[o++] = ',';
		memcpy(buf + o, tab[i].name, strlen(tab[i].name));
		o += strlen(tab[i].name);
		buf[o] = '\0';
		first = 0;
	}
}

#endif /* ENTROPY_GUARD_SCORE_H */
