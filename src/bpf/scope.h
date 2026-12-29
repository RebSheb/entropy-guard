/* SPDX-License-Identifier: Dual MIT/GPL
 *
 * Path and process scope. Pure comparisons shared by the probe and tests.
 *
 * String rules are directory prefixes on '/' components (so /tmp does not
 * match /tmp2). A canary wins over an ignore of a parent. The probe does
 * not use bpf_d_path for the decision: that string is relative to the
 * writer's mount namespace, so a host --watch drops container writes.
 * Userspace stats each rule (and an overlay upperdir) at load and the
 * probe walks dentry ancestors by host dev+inode, up to EG_WALK_DEPTH.
 * A walk that stops early fails open: the write is kept.
 *
 * Process rules are comm (15 characters plus NUL), full exe path, or
 * cgroup id. IGNORE beats NOFREEZE.
 */

#ifndef ENTROPY_GUARD_SCOPE_H
#define ENTROPY_GUARD_SCOPE_H

#include "entropy.h"

#ifndef __always_inline
#define __always_inline inline __attribute__((always_inline))
#endif

#define EG_SCOPE_DEPTH 8
#define EG_SCOPE_COMP_LEN 32
#define EG_SCOPE_COMP_MAX 31
#define EG_SCOPE_RULES 24
#define EG_PROC_RULES 16
#define EG_COMM_LEN ENTROPY_COMM_LEN
/* Rootless volume and overlay-upper chains run past 8 components. */
#define EG_WALK_DEPTH 24
#define EG_INO_RULES 48
#define EG_DEEP_PATHS 24
#define EG_DEEP_PATH_LEN 512

enum eg_path_kind {
	EG_PATH_NONE = 0,
	EG_PATH_WATCH = 1,
	EG_PATH_IGNORE = 2,
	EG_PATH_CANARY = 3,
};

enum eg_proc_kind {
	EG_PROC_TRACK = 0,
	EG_PROC_IGNORE = 1,
	EG_PROC_NOFREEZE = 2,
};

struct eg_scope_cfg {
	__u32 npath;
	__u32 nwatch;
	__u32 nproc;
	__u16 magic_high_mbit;
	__u8 path_filter; /* 1 if any string path rule is installed */
	__u8 check_exe; /* 1 if any process rule matches an exe path */
	__u8 check_cgroup;
	__u8 ino_filter; /* 1 if dev+inode rules are installed */
	__u8 _pad[2];
	__u32 nino;
	__u32 nwatch_ino; /* watch rules among ino_rules; BPF uses this */
	/* Host `/` inode. A d_parent walk that stops earlier is a mount root. */
	__u64 host_root_ino;
	__u32 host_root_dev;
	__u32 _pad_root;
};

struct eg_path_rule {
	__u64 prefix_hash; /* hash of comp[0..ncomp) from the root */
	char comp[EG_SCOPE_DEPTH][EG_SCOPE_COMP_LEN];
	__u8 len[EG_SCOPE_DEPTH];
	__u8 kind;
	__u8 ncomp;
	__u8 _pad[6];
};

/* Host dev (kernel dev_t) + inode. kind is eg_path_kind. */
struct eg_ino_key {
	__u64 ino;
	__u32 dev;
	__u32 _pad;
};

struct eg_ino_rule {
	struct eg_ino_key key;
	__u8 kind;
	__u8 _pad[7];
};

struct eg_proc_rule {
	__u64 cgroup_id;
	__u64 exe_hash; /* full exe path, same mix as eg_walk.prefix_hash */
	char exe[EG_SCOPE_DEPTH][EG_SCOPE_COMP_LEN];
	char comm[EG_COMM_LEN];
	__u8 exe_len[EG_SCOPE_DEPTH];
	__u8 kind;
	__u8 has_comm;
	__u8 has_exe;
	__u8 has_cgroup;
	__u8 exe_n;
	__u8 exe_prefix; /* 1 = match this path as a directory prefix */
	__u8 _pad[2];
};

/* comp[0] is the root-most component ("home" for /home/user).
 * prefix_hash[i] covers comp[0..i] inclusive. */
struct eg_walk {
	__u64 prefix_hash[EG_SCOPE_DEPTH];
	char comp[EG_SCOPE_DEPTH][EG_SCOPE_COMP_LEN];
	__u8 len[EG_SCOPE_DEPTH];
	__u8 n;
	__u8 from_root;
	__u8 _pad[6];
};

struct eg_magic_key {
	__u64 ino;
	__u32 dev;
	__u32 _pad;
};

struct eg_magic_val {
	__u8 type;
	__u8 _pad[7];
};

/* FNV-1a over bytes [0, len). Slot is EG_SCOPE_COMP_LEN wide.
 * Straight-line on purpose: a C loop in this probe fails the verifier.
 */
#define EG_FNV_PRIME 1099511628211ULL
#define EG_FNV_OFF 14695981039346656037ULL

__attribute__((noinline)) static __u64 eg_fnv(const char *s, __u8 len)
{
	__u64 h = EG_FNV_OFF;
	__u8 i;

	if (!s)
		return 0;
	/* Constant bound, no early exit: small stack, verifier can count trips.
	 * A fully unrolled body spills hundreds of bytes and breaks the
	 * 512-byte combined call-stack limit. */
	for (i = 0; i < EG_SCOPE_COMP_MAX; i++) {
		__u64 mask = (i < len) ? 0xffULL : 0ULL;

		h ^= ((__u64)(__u8)s[i]) & mask;
		h *= EG_FNV_PRIME;
	}
	h ^= (__u64)len;
	return h;
}

static __always_inline __u64 eg_mix(__u64 h, __u64 comp)
{
	h ^= comp;
	h *= EG_FNV_PRIME;
	return h;
}

/* Fill prefix_hash[i] for i in 0..n-1. No-op unless the walk reached root. */
__attribute__((noinline)) __attribute__((unused)) static void eg_walk_hash(struct eg_walk *w)
{
	__u64 h = EG_FNV_OFF;

	if (!w)
		return;
	w->prefix_hash[0] = 0;
	w->prefix_hash[1] = 0;
	w->prefix_hash[2] = 0;
	w->prefix_hash[3] = 0;
	w->prefix_hash[4] = 0;
	w->prefix_hash[5] = 0;
	w->prefix_hash[6] = 0;
	w->prefix_hash[7] = 0;
	if (!w->from_root || w->n == 0)
		return;
	if (w->n > 0) {
		h = eg_mix(h, eg_fnv(w->comp[0], w->len[0]));
		w->prefix_hash[0] = h;
	}
	if (w->n > 1) {
		h = eg_mix(h, eg_fnv(w->comp[1], w->len[1]));
		w->prefix_hash[1] = h;
	}
	if (w->n > 2) {
		h = eg_mix(h, eg_fnv(w->comp[2], w->len[2]));
		w->prefix_hash[2] = h;
	}
	if (w->n > 3) {
		h = eg_mix(h, eg_fnv(w->comp[3], w->len[3]));
		w->prefix_hash[3] = h;
	}
	if (w->n > 4) {
		h = eg_mix(h, eg_fnv(w->comp[4], w->len[4]));
		w->prefix_hash[4] = h;
	}
	if (w->n > 5) {
		h = eg_mix(h, eg_fnv(w->comp[5], w->len[5]));
		w->prefix_hash[5] = h;
	}
	if (w->n > 6) {
		h = eg_mix(h, eg_fnv(w->comp[6], w->len[6]));
		w->prefix_hash[6] = h;
	}
	if (w->n > 7) {
		h = eg_mix(h, eg_fnv(w->comp[7], w->len[7]));
		w->prefix_hash[7] = h;
	}
}

__attribute__((noinline)) static int eg_comm_eq(const char *rule, const char *comm)
{
	if (!rule || !comm || !rule[0])
		return 0;
	if (rule[0] != comm[0])
		return 0;
	if (!rule[0])
		return 1;
	if (rule[1] != comm[1])
		return 0;
	if (!rule[1])
		return 1;
	if (rule[2] != comm[2])
		return 0;
	if (!rule[2])
		return 1;
	if (rule[3] != comm[3])
		return 0;
	if (!rule[3])
		return 1;
	if (rule[4] != comm[4])
		return 0;
	if (!rule[4])
		return 1;
	if (rule[5] != comm[5])
		return 0;
	if (!rule[5])
		return 1;
	if (rule[6] != comm[6])
		return 0;
	if (!rule[6])
		return 1;
	if (rule[7] != comm[7])
		return 0;
	if (!rule[7])
		return 1;
	if (rule[8] != comm[8])
		return 0;
	if (!rule[8])
		return 1;
	if (rule[9] != comm[9])
		return 0;
	if (!rule[9])
		return 1;
	if (rule[10] != comm[10])
		return 0;
	if (!rule[10])
		return 1;
	if (rule[11] != comm[11])
		return 0;
	if (!rule[11])
		return 1;
	if (rule[12] != comm[12])
		return 0;
	if (!rule[12])
		return 1;
	if (rule[13] != comm[13])
		return 0;
	if (!rule[13])
		return 1;
	if (rule[14] != comm[14])
		return 0;
	if (!rule[14])
		return 1;
	if (rule[15] != comm[15])
		return 0;
	return 1;
}

/* Root prefix. Requires the walk reached the filesystem root. */
__attribute__((noinline)) __attribute__((unused)) static int eg_path_is_prefix(const struct eg_path_rule *r,
						      const struct eg_walk *w)
{
	__u64 got = 0;

	if (!r || !w || !w->from_root || !r->prefix_hash)
		return 0;
	if (r->ncomp == 0 || r->ncomp > w->n || r->ncomp > EG_SCOPE_DEPTH)
		return 0;
	if (r->ncomp == 1)
		got = w->prefix_hash[0];
	else if (r->ncomp == 2)
		got = w->prefix_hash[1];
	else if (r->ncomp == 3)
		got = w->prefix_hash[2];
	else if (r->ncomp == 4)
		got = w->prefix_hash[3];
	else if (r->ncomp == 5)
		got = w->prefix_hash[4];
	else if (r->ncomp == 6)
		got = w->prefix_hash[5];
	else if (r->ncomp == 7)
		got = w->prefix_hash[6];
	else if (r->ncomp == 8)
		got = w->prefix_hash[7];
	return got != 0 && got == r->prefix_hash;
}

/* Full exe path, or a directory prefix when r->exe_prefix is set. */
__attribute__((noinline)) static int eg_exe_eq(const struct eg_proc_rule *r,
					      const struct eg_walk *exe,
					      int have_exe)
{
	__u64 got = 0;

	if (!r || !r->has_exe || !have_exe || !exe || !exe->from_root)
		return 0;
	if (!r->exe_hash || r->exe_n == 0 || r->exe_n > EG_SCOPE_DEPTH)
		return 0;
	if (r->exe_prefix) {
		if (r->exe_n > exe->n)
			return 0;
	} else if (r->exe_n != exe->n) {
		return 0;
	}
	if (r->exe_n == 1)
		got = exe->prefix_hash[0];
	else if (r->exe_n == 2)
		got = exe->prefix_hash[1];
	else if (r->exe_n == 3)
		got = exe->prefix_hash[2];
	else if (r->exe_n == 4)
		got = exe->prefix_hash[3];
	else if (r->exe_n == 5)
		got = exe->prefix_hash[4];
	else if (r->exe_n == 6)
		got = exe->prefix_hash[5];
	else if (r->exe_n == 7)
		got = exe->prefix_hash[6];
	else if (r->exe_n == 8)
		got = exe->prefix_hash[7];
	return got != 0 && got == r->exe_hash;
}

static __always_inline int eg_scope_decide(int canary, int ignored, int watched,
					   __u32 nwatch, int path_filter)
{
	if (!path_filter)
		return 1;
	if (canary)
		return 1;
	if (ignored)
		return 0;
	if (nwatch && !watched)
		return 0;
	return 1;
}

static __always_inline int eg_ino_key_eq(const struct eg_ino_key *a,
					const struct eg_ino_key *b)
{
	return a && b && a->ino && a->ino == b->ino && a->dev == b->dev;
}

/* anc[0] is the file. reached_root is 1 only when the walk hit the host
 * `/` inode. Stopping at a bind or volume mount root is unfinished: a miss
 * fails open (keep). A canary, ignore, or watch already seen still applies.
 */
static __always_inline int eg_ino_keep(const struct eg_ino_rule *rules, __u32 nrule,
				      __u32 nwatch, const struct eg_ino_key *anc,
				      __u32 nanc, int reached_root)
{
	int canary = 0, ignored = 0, watched = 0;
	__u32 i, j;

	if (!rules || nrule == 0)
		return 1;
	if (!anc || nanc == 0)
		return 1;
	if (nrule > EG_INO_RULES)
		nrule = EG_INO_RULES;
	if (nanc > EG_WALK_DEPTH)
		nanc = EG_WALK_DEPTH;
	for (i = 0; i < nanc; i++) {
		for (j = 0; j < nrule; j++) {
			if (!eg_ino_key_eq(&rules[j].key, &anc[i]))
				continue;
			if (rules[j].kind == EG_PATH_CANARY)
				canary = 1;
			else if (rules[j].kind == EG_PATH_IGNORE)
				ignored = 1;
			else if (rules[j].kind == EG_PATH_WATCH)
				watched = 1;
		}
	}
	if (!reached_root && !canary && !ignored && !watched)
		return 1;
	return eg_scope_decide(canary, ignored, watched, nwatch, 1);
}

/*
 * One process rule. Fields that are set are ANDed. Parser sets only one
 * of comm / exe / cgroup per rule. Returns EG_PROC_TRACK when the rule
 * does not match.
 */
static __always_inline int eg_proc_rule_applies(const struct eg_proc_rule *r,
						const char *comm,
						const struct eg_walk *exe,
						int have_exe, __u64 cg,
						int have_cg)
{
	if (!r || r->kind == EG_PROC_TRACK)
		return EG_PROC_TRACK;
	if (r->has_comm) {
		if (!eg_comm_eq(r->comm, comm))
			return EG_PROC_TRACK;
	}
	if (r->has_exe) {
		if (!eg_exe_eq(r, exe, have_exe))
			return EG_PROC_TRACK;
	}
	if (r->has_cgroup) {
		if (!have_cg || cg != r->cgroup_id)
			return EG_PROC_TRACK;
	}
	if (!r->has_comm && !r->has_exe && !r->has_cgroup)
		return EG_PROC_TRACK;
	return r->kind;
}

static __always_inline int eg_proc_combine(int kind, int add)
{
	if (add == EG_PROC_IGNORE || kind == EG_PROC_IGNORE)
		return EG_PROC_IGNORE;
	if (add == EG_PROC_NOFREEZE || kind == EG_PROC_NOFREEZE)
		return EG_PROC_NOFREEZE;
	return EG_PROC_TRACK;
}

#endif /* ENTROPY_GUARD_SCOPE_H */
