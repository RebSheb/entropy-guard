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

#include "entropy.h"
#include "magic.h"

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
	__u8 in_use;
	__u8 nseries;
	__u8 head; /* next write index */
	__u8 _pad;
	char comm[ENTROPY_COMM_LEN];
	struct telem_point series[TELEM_SERIES];
};

#define TELEM_CTRS 8

struct telem_ctr {
	char id[64];
	char name[64];
	char image[96];
	__u64 windows;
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
	__u64 ringbuf_lag_bytes; /* unread bytes in the entropy ring */
};

static inline void telemetry_init(struct telemetry *t)
{
	if (t)
		memset(t, 0, sizeof(*t));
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

		p->series[idx] = pt;
		if (e->magic_flips > p->last_window_flips) {
			__u32 d = e->magic_flips - p->last_window_flips;

			p->magic_flips += d;
			t->magic_flips += d;
		}
		p->last_window_flips = e->magic_flips;
	} else {
		p->series[p->head] = pt;
		p->head = (p->head + 1) % TELEM_SERIES;
		if (p->nseries < TELEM_SERIES)
			p->nseries++;
		p->last_ktime = e->ktime_ns;
		p->last_window_flips = e->magic_flips;
		p->magic_flips += e->magic_flips;
		t->magic_flips += e->magic_flips;
		t->windows++;
	}
	if (e->magic_flips)
		telem_note_magic(t, e);
}

static inline void telemetry_on_warn(struct telemetry *t, __u32 tgid)
{
	struct telem_proc *p;

	if (!t)
		return;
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
	t->actions++;
	p = telem_get(t, tgid);
	if (p)
		p->actions++;
}

static inline void telemetry_on_canary(struct telemetry *t)
{
	if (t)
		t->canary_trips++;
}

static inline void telemetry_on_freeze(struct telemetry *t, int mode)
{
	if (!t)
		return;
	/* mode: 0 dry-run, 1 real, 2 allowlisted */
	if (mode == 1)
		t->freezes_real++;
	else if (mode == 2)
		t->freezes_allowlisted++;
	else
		t->freezes_dry_run++;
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
	char line[512];
	char comm[ENTROPY_COMM_LEN * 2];

	if (!buf || sz == 0)
		return 0;
	buf[0] = '\0';
	if (!t)
		return 0;
	snprintf(line, sizeof(line),
		 "windows=%llu canary_trips=%llu freezes_dry_run=%llu freezes_real=%llu freezes_allowlisted=%llu magic_flips=%llu warns=%llu actions=%llu\n",
		 (unsigned long long)t->windows,
		 (unsigned long long)t->canary_trips,
		 (unsigned long long)t->freezes_dry_run,
		 (unsigned long long)t->freezes_real,
		 (unsigned long long)t->freezes_allowlisted,
		 (unsigned long long)t->magic_flips,
		 (unsigned long long)t->warns, (unsigned long long)t->actions);
	telem_append(buf, sz, &used, line);

	telem_rank(t, order, &n);
	shown = n > TELEM_TOP ? TELEM_TOP : n;
	for (i = 0; i < shown; i++) {
		const struct telem_proc *p = &t->procs[order[i]];
		__u16 mx = telem_latest_max(p);
		__u8 s;

		telem_escape_label(p->comm, comm, sizeof(comm));
		snprintf(line, sizeof(line),
			 "hot tgid=%u comm=%s entropy_max=%u.%03u warns=%u actions=%u magic_flips=%u\n",
			 p->tgid, comm[0] ? comm : "-", mx / 1000, mx % 1000,
			 p->warns, p->actions, p->magic_flips);
		if (telem_append(buf, sz, &used, line) != 0)
			break;
		for (s = 0; s < p->nseries; s++) {
			const struct telem_point *pt = telem_series_at(p, s);

			if (!pt)
				continue;
			snprintf(line, sizeof(line),
				 "series idx=%u tgid=%u ktime_ns=%llu entropy_max=%u.%03u entropy_mean=%u.%03u bytes=%llu writes=%u magic_flips=%u\n",
				 s, p->tgid, (unsigned long long)pt->ktime_ns,
				 pt->entropy_max_mbit / 1000,
				 pt->entropy_max_mbit % 1000,
				 pt->entropy_mean_mbit / 1000,
				 pt->entropy_mean_mbit % 1000,
				 (unsigned long long)pt->bytes, pt->writes,
				 pt->magic_flips);
			if (telem_append(buf, sz, &used, line) != 0)
				break;
		}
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
	TELEM_COUNTER("ringbuf_lag_bytes",
		      "Unread bytes in the entropy ring buffer",
		      ringbuf_lag_bytes);
#undef TELEM_COUNTER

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
				 "entropy_guard_tgid_series_entropy_max_mbit{tgid=\"%u\",comm=\"%s\",idx=\"%u\"} %u\n",
				 p->tgid, comm, s, pt->entropy_max_mbit);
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
	return used;
}

#endif /* ENTROPY_GUARD_TELEMETRY_H */
