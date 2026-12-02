// SPDX-License-Identifier: Dual BSD/GPL
/*
 * Log-only CO-RE probe: count every vfs_write, Shannon-sample a
 * configurable subset (default: first 2 writes, new inodes, every 16th),
 * escalate that tgid after a hot sample, emit one ring-buffer event per
 * tgid window (and immediately on first escalate).
 *
 * No deny path. LSM hooks are reserved for a later optional -EPERM.
 */

#include <linux/types.h>
#include <linux/bpf.h>

#include "entropy.h"

#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>
#include <bpf/bpf_core_read.h>

#include "shannon.h"
#include "sample.h"
#include "magic.h"
#include "scope.h"

char LICENSE[] SEC("license") = "Dual BSD/GPL";

typedef unsigned short umode_t;
typedef __s64 loff_t;

#ifndef CLOCK_MONOTONIC
#define CLOCK_MONOTONIC 1
#endif

/* Minimal CO-RE views of kernel types we actually touch. Field offsets
 * are relocated from the running kernel's BTF at load time. */
struct super_block___eg {
	__u32 s_dev;
} __attribute__((preserve_access_index));

struct inode___eg {
	umode_t i_mode;
	unsigned long i_ino;
	struct super_block___eg *i_sb;
} __attribute__((preserve_access_index));

struct qstr___eg {
	const unsigned char *name;
} __attribute__((preserve_access_index));

struct dentry___eg {
	struct qstr___eg d_name;
	struct dentry___eg *d_parent;
} __attribute__((preserve_access_index));

struct path___eg {
	struct dentry___eg *dentry;
} __attribute__((preserve_access_index));

struct file___eg {
	struct inode___eg *f_inode;
	struct path___eg f_path;
} __attribute__((preserve_access_index));

struct mm_struct___eg {
	struct file___eg *exe_file;
} __attribute__((preserve_access_index));

struct task_struct___eg {
	struct mm_struct___eg *mm;
} __attribute__((preserve_access_index));

struct eg_walk_scratch {
	struct eg_walk leaf;
	struct eg_walk root;
	char name[EG_SCOPE_COMP_LEN];
};

struct vfsmount;

struct path {
	struct vfsmount *mnt;
	struct dentry *dentry;
} __attribute__((preserve_access_index));

struct file {
	struct inode___eg *f_inode;
	struct path f_path;
} __attribute__((preserve_access_index));

#ifndef MAY_WRITE
#define MAY_WRITE 0x00000002
#endif
#ifndef MAY_APPEND
#define MAY_APPEND 0x00000008
#endif

#ifndef S_IFMT
#define S_IFMT 00170000
#endif
#ifndef S_IFREG
#define S_IFREG 0100000
#endif

struct scratch {
	__u32 count[256];
	__u8 sample[ENTROPY_SAMPLE_SIZE];
};

struct tgid_window {
	struct bpf_timer timer;
	__u64 start_ns;
	__u64 bytes;
	__u64 entropy_sum_mbit;
	__u32 writes;
	__u32 unique_inodes;
	__u32 samples;
	__u32 pid;
	__u32 uid;
	__u32 tgid;
	__u32 gen;
	__u16 entropy_max_mbit;
	__u8 unique_capped;
	__u8 escalated;
	__u8 emitted_hot;
	__u8 escalate_windows_left;
	__u8 nofreeze;
	__u8 magic_from;
	__u8 magic_to;
	__u8 _pad_w;
	__u32 magic_flips;
	__u64 magic_ino;
	char comm[ENTROPY_COMM_LEN];
};

struct seen_key {
	__u32 tgid;
	__u32 gen;
	__u64 ino;
};

struct {
	__uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, struct scratch);
} scratch_map SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_RINGBUF);
	__uint(max_entries, 1 << 18); /* 256 KiB */
} events SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, __u32);
} skip_tgid SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, __u64);
} window_ns_map SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, struct entropy_sample_cfg);
} sample_cfg SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, struct eg_scope_cfg);
} scope_cfg SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, EG_SCOPE_RULES);
	__type(key, __u32);
	__type(value, struct eg_path_rule);
} path_rules SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, EG_PROC_RULES);
	__type(key, __u32);
	__type(value, struct eg_proc_rule);
} proc_rules SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_LRU_HASH);
	__uint(max_entries, 8192);
	__type(key, struct eg_magic_key);
	__type(value, struct eg_magic_val);
} magic_cache SEC(".maps");

/* Exe-path decision per tgid (comm and cgroup are rechecked). */
struct {
	__uint(type, BPF_MAP_TYPE_LRU_HASH);
	__uint(max_entries, 1024);
	__type(key, __u32);
	__type(value, __u32);
} proc_exe_cache SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, struct eg_walk_scratch);
} walk_scratch SEC(".maps");

/* Absolute path from bpf_d_path plus the walk parsed out of it. */
struct eg_path_scratch {
	char s[256];
	struct eg_walk w;
};

struct {
	__uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, struct eg_path_scratch);
} path_scratch SEC(".maps");

struct eg_verdict_key {
	__u64 ino;
	__u32 dev;
	__u32 _pad;
};

struct eg_verdict {
	__u8 keep; /* 1 = score the write, 0 = drop */
	__u8 capped; /* 1 = past EG_SCOPE_DEPTH, failed open */
	__u8 _pad[6];
};

struct {
	__uint(type, BPF_MAP_TYPE_LRU_HASH);
	__uint(max_entries, 8192);
	__type(key, struct eg_verdict_key);
	__type(value, struct eg_verdict);
} path_verdict SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, __u64);
} event_drops SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 4096);
	__type(key, __u32);
	__type(value, struct tgid_window);
} windows SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_LRU_HASH);
	__uint(max_entries, 16384);
	__type(key, struct seen_key);
	__type(value, __u8);
} seen_inodes SEC(".maps");

static __always_inline __u64 get_window_ns(void)
{
	__u32 key = 0;
	__u64 *p = bpf_map_lookup_elem(&window_ns_map, &key);

	if (!p || *p == 0)
		return ENTROPY_DEFAULT_WINDOW_NS;
	return *p;
}

static __always_inline const struct entropy_sample_cfg *get_sample_cfg(void)
{
	__u32 key = 0;

	return bpf_map_lookup_elem(&sample_cfg, &key);
}

static __always_inline const struct eg_scope_cfg *get_scope_cfg(void)
{
	__u32 key = 0;

	return bpf_map_lookup_elem(&scope_cfg, &key);
}

/* Leaf-first in scratch->leaf, then root-first in scratch->root. */
__attribute__((noinline)) static void eg_fill_walk(struct dentry___eg *dentry,
						  struct eg_walk_scratch *sc)
{
	struct dentry___eg *cur = dentry;
	struct eg_walk *leaf;
	__u8 i;

	if (!sc)
		return;
	__builtin_memset(sc, 0, sizeof(*sc));
	leaf = &sc->leaf;
	if (!cur)
		return;

#pragma unroll
	for (i = 0; i < EG_SCOPE_DEPTH; i++) {
		const unsigned char *name_ptr;
		struct dentry___eg *parent;
		int nread;
		__u8 len;
		__u8 k;

		if (!cur)
			break;
		parent = BPF_CORE_READ(cur, d_parent);
		name_ptr = BPF_CORE_READ(cur, d_name.name);
		if (!name_ptr || !parent) {
			leaf->from_root = 0;
			break;
		}
		nread = bpf_probe_read_kernel_str(sc->name, EG_SCOPE_COMP_LEN,
						  name_ptr);
		if (nread <= 1) {
			leaf->from_root = 0;
			break;
		}
		len = (__u8)(nread - 1);
		if ((len == 1 && sc->name[0] == '/') || parent == cur) {
			leaf->from_root = 1;
			break;
		}
#pragma unroll
		for (k = 0; k < EG_SCOPE_COMP_LEN; k++)
			leaf->comp[i][k] = sc->name[k];
		leaf->len[i] = len;
		leaf->n = (__u8)(i + 1);
		cur = parent;
	}
	if (!leaf->from_root && leaf->n == EG_SCOPE_DEPTH && cur) {
		struct dentry___eg *parent = BPF_CORE_READ(cur, d_parent);

		if (parent && parent == cur)
			leaf->from_root = 1;
	}

	sc->root.n = leaf->n;
	sc->root.from_root = leaf->from_root;
#pragma unroll
	for (i = 0; i < EG_SCOPE_DEPTH; i++) {
		__u8 j;

#pragma unroll
		for (j = 0; j < EG_SCOPE_DEPTH; j++) {
			__u8 k;

			if ((__u8)(i + j + 1) != leaf->n)
				continue;
#pragma unroll
			for (k = 0; k < EG_SCOPE_COMP_LEN; k++)
				sc->root.comp[j][k] = leaf->comp[i][k];
			sc->root.len[j] = leaf->len[i];
		}
	}
}

struct eg_apply_args {
	const struct eg_proc_rule *r;
	const char *comm;
	const struct eg_walk *exe;
	__u64 cg;
	__u8 have_exe;
	__u8 have_cg;
};

__attribute__((noinline)) static int eg_proc_applies(struct eg_apply_args *a)
{
	if (!a)
		return EG_PROC_TRACK;
	return eg_proc_rule_applies(a->r, a->comm, a->exe, a->have_exe, a->cg,
				    a->have_cg);
}

/* 1 = keep the write. Canary prefixes beat an ignored parent.
 * A walk that is not anchored at the root (depth cap, or bpf_d_path
 * could not return the absolute path) fails open.
 */
__attribute__((noinline)) static int eg_rules_keep(struct eg_walk *w)
{
	const struct eg_scope_cfg *cfg;
	__u32 zero = 0;
	int canary = 0, ignored = 0, watched = 0;

	if (!w || !w->from_root)
		return 1;
	cfg = bpf_map_lookup_elem(&scope_cfg, &zero);
	if (!cfg || !cfg->path_filter)
		return 1;
	{
		__u32 rk;
		rk = 0;
		if (cfg->npath > 0) {
			struct eg_path_rule *r = bpf_map_lookup_elem(&path_rules, &rk);

			if (r && eg_path_is_prefix(r, w)) {
				if (r->kind == EG_PATH_CANARY)
					canary = 1;
				else if (r->kind == EG_PATH_IGNORE)
					ignored = 1;
				else if (r->kind == EG_PATH_WATCH)
					watched = 1;
			}
		}
		rk = 1;
		if (cfg->npath > 1) {
			struct eg_path_rule *r = bpf_map_lookup_elem(&path_rules, &rk);

			if (r && eg_path_is_prefix(r, w)) {
				if (r->kind == EG_PATH_CANARY)
					canary = 1;
				else if (r->kind == EG_PATH_IGNORE)
					ignored = 1;
				else if (r->kind == EG_PATH_WATCH)
					watched = 1;
			}
		}
		rk = 2;
		if (cfg->npath > 2) {
			struct eg_path_rule *r = bpf_map_lookup_elem(&path_rules, &rk);

			if (r && eg_path_is_prefix(r, w)) {
				if (r->kind == EG_PATH_CANARY)
					canary = 1;
				else if (r->kind == EG_PATH_IGNORE)
					ignored = 1;
				else if (r->kind == EG_PATH_WATCH)
					watched = 1;
			}
		}
		rk = 3;
		if (cfg->npath > 3) {
			struct eg_path_rule *r = bpf_map_lookup_elem(&path_rules, &rk);

			if (r && eg_path_is_prefix(r, w)) {
				if (r->kind == EG_PATH_CANARY)
					canary = 1;
				else if (r->kind == EG_PATH_IGNORE)
					ignored = 1;
				else if (r->kind == EG_PATH_WATCH)
					watched = 1;
			}
		}
		rk = 4;
		if (cfg->npath > 4) {
			struct eg_path_rule *r = bpf_map_lookup_elem(&path_rules, &rk);

			if (r && eg_path_is_prefix(r, w)) {
				if (r->kind == EG_PATH_CANARY)
					canary = 1;
				else if (r->kind == EG_PATH_IGNORE)
					ignored = 1;
				else if (r->kind == EG_PATH_WATCH)
					watched = 1;
			}
		}
		rk = 5;
		if (cfg->npath > 5) {
			struct eg_path_rule *r = bpf_map_lookup_elem(&path_rules, &rk);

			if (r && eg_path_is_prefix(r, w)) {
				if (r->kind == EG_PATH_CANARY)
					canary = 1;
				else if (r->kind == EG_PATH_IGNORE)
					ignored = 1;
				else if (r->kind == EG_PATH_WATCH)
					watched = 1;
			}
		}
		rk = 6;
		if (cfg->npath > 6) {
			struct eg_path_rule *r = bpf_map_lookup_elem(&path_rules, &rk);

			if (r && eg_path_is_prefix(r, w)) {
				if (r->kind == EG_PATH_CANARY)
					canary = 1;
				else if (r->kind == EG_PATH_IGNORE)
					ignored = 1;
				else if (r->kind == EG_PATH_WATCH)
					watched = 1;
			}
		}
		rk = 7;
		if (cfg->npath > 7) {
			struct eg_path_rule *r = bpf_map_lookup_elem(&path_rules, &rk);

			if (r && eg_path_is_prefix(r, w)) {
				if (r->kind == EG_PATH_CANARY)
					canary = 1;
				else if (r->kind == EG_PATH_IGNORE)
					ignored = 1;
				else if (r->kind == EG_PATH_WATCH)
					watched = 1;
			}
		}
		rk = 8;
		if (cfg->npath > 8) {
			struct eg_path_rule *r = bpf_map_lookup_elem(&path_rules, &rk);

			if (r && eg_path_is_prefix(r, w)) {
				if (r->kind == EG_PATH_CANARY)
					canary = 1;
				else if (r->kind == EG_PATH_IGNORE)
					ignored = 1;
				else if (r->kind == EG_PATH_WATCH)
					watched = 1;
			}
		}
		rk = 9;
		if (cfg->npath > 9) {
			struct eg_path_rule *r = bpf_map_lookup_elem(&path_rules, &rk);

			if (r && eg_path_is_prefix(r, w)) {
				if (r->kind == EG_PATH_CANARY)
					canary = 1;
				else if (r->kind == EG_PATH_IGNORE)
					ignored = 1;
				else if (r->kind == EG_PATH_WATCH)
					watched = 1;
			}
		}
		rk = 10;
		if (cfg->npath > 10) {
			struct eg_path_rule *r = bpf_map_lookup_elem(&path_rules, &rk);

			if (r && eg_path_is_prefix(r, w)) {
				if (r->kind == EG_PATH_CANARY)
					canary = 1;
				else if (r->kind == EG_PATH_IGNORE)
					ignored = 1;
				else if (r->kind == EG_PATH_WATCH)
					watched = 1;
			}
		}
		rk = 11;
		if (cfg->npath > 11) {
			struct eg_path_rule *r = bpf_map_lookup_elem(&path_rules, &rk);

			if (r && eg_path_is_prefix(r, w)) {
				if (r->kind == EG_PATH_CANARY)
					canary = 1;
				else if (r->kind == EG_PATH_IGNORE)
					ignored = 1;
				else if (r->kind == EG_PATH_WATCH)
					watched = 1;
			}
		}
		rk = 12;
		if (cfg->npath > 12) {
			struct eg_path_rule *r = bpf_map_lookup_elem(&path_rules, &rk);

			if (r && eg_path_is_prefix(r, w)) {
				if (r->kind == EG_PATH_CANARY)
					canary = 1;
				else if (r->kind == EG_PATH_IGNORE)
					ignored = 1;
				else if (r->kind == EG_PATH_WATCH)
					watched = 1;
			}
		}
		rk = 13;
		if (cfg->npath > 13) {
			struct eg_path_rule *r = bpf_map_lookup_elem(&path_rules, &rk);

			if (r && eg_path_is_prefix(r, w)) {
				if (r->kind == EG_PATH_CANARY)
					canary = 1;
				else if (r->kind == EG_PATH_IGNORE)
					ignored = 1;
				else if (r->kind == EG_PATH_WATCH)
					watched = 1;
			}
		}
		rk = 14;
		if (cfg->npath > 14) {
			struct eg_path_rule *r = bpf_map_lookup_elem(&path_rules, &rk);

			if (r && eg_path_is_prefix(r, w)) {
				if (r->kind == EG_PATH_CANARY)
					canary = 1;
				else if (r->kind == EG_PATH_IGNORE)
					ignored = 1;
				else if (r->kind == EG_PATH_WATCH)
					watched = 1;
			}
		}
		rk = 15;
		if (cfg->npath > 15) {
			struct eg_path_rule *r = bpf_map_lookup_elem(&path_rules, &rk);

			if (r && eg_path_is_prefix(r, w)) {
				if (r->kind == EG_PATH_CANARY)
					canary = 1;
				else if (r->kind == EG_PATH_IGNORE)
					ignored = 1;
				else if (r->kind == EG_PATH_WATCH)
					watched = 1;
			}
		}
		rk = 16;
		if (cfg->npath > 16) {
			struct eg_path_rule *r = bpf_map_lookup_elem(&path_rules, &rk);

			if (r && eg_path_is_prefix(r, w)) {
				if (r->kind == EG_PATH_CANARY)
					canary = 1;
				else if (r->kind == EG_PATH_IGNORE)
					ignored = 1;
				else if (r->kind == EG_PATH_WATCH)
					watched = 1;
			}
		}
		rk = 17;
		if (cfg->npath > 17) {
			struct eg_path_rule *r = bpf_map_lookup_elem(&path_rules, &rk);

			if (r && eg_path_is_prefix(r, w)) {
				if (r->kind == EG_PATH_CANARY)
					canary = 1;
				else if (r->kind == EG_PATH_IGNORE)
					ignored = 1;
				else if (r->kind == EG_PATH_WATCH)
					watched = 1;
			}
		}
		rk = 18;
		if (cfg->npath > 18) {
			struct eg_path_rule *r = bpf_map_lookup_elem(&path_rules, &rk);

			if (r && eg_path_is_prefix(r, w)) {
				if (r->kind == EG_PATH_CANARY)
					canary = 1;
				else if (r->kind == EG_PATH_IGNORE)
					ignored = 1;
				else if (r->kind == EG_PATH_WATCH)
					watched = 1;
			}
		}
		rk = 19;
		if (cfg->npath > 19) {
			struct eg_path_rule *r = bpf_map_lookup_elem(&path_rules, &rk);

			if (r && eg_path_is_prefix(r, w)) {
				if (r->kind == EG_PATH_CANARY)
					canary = 1;
				else if (r->kind == EG_PATH_IGNORE)
					ignored = 1;
				else if (r->kind == EG_PATH_WATCH)
					watched = 1;
			}
		}
		rk = 20;
		if (cfg->npath > 20) {
			struct eg_path_rule *r = bpf_map_lookup_elem(&path_rules, &rk);

			if (r && eg_path_is_prefix(r, w)) {
				if (r->kind == EG_PATH_CANARY)
					canary = 1;
				else if (r->kind == EG_PATH_IGNORE)
					ignored = 1;
				else if (r->kind == EG_PATH_WATCH)
					watched = 1;
			}
		}
		rk = 21;
		if (cfg->npath > 21) {
			struct eg_path_rule *r = bpf_map_lookup_elem(&path_rules, &rk);

			if (r && eg_path_is_prefix(r, w)) {
				if (r->kind == EG_PATH_CANARY)
					canary = 1;
				else if (r->kind == EG_PATH_IGNORE)
					ignored = 1;
				else if (r->kind == EG_PATH_WATCH)
					watched = 1;
			}
		}
		rk = 22;
		if (cfg->npath > 22) {
			struct eg_path_rule *r = bpf_map_lookup_elem(&path_rules, &rk);

			if (r && eg_path_is_prefix(r, w)) {
				if (r->kind == EG_PATH_CANARY)
					canary = 1;
				else if (r->kind == EG_PATH_IGNORE)
					ignored = 1;
				else if (r->kind == EG_PATH_WATCH)
					watched = 1;
			}
		}
		rk = 23;
		if (cfg->npath > 23) {
			struct eg_path_rule *r = bpf_map_lookup_elem(&path_rules, &rk);

			if (r && eg_path_is_prefix(r, w)) {
				if (r->kind == EG_PATH_CANARY)
					canary = 1;
				else if (r->kind == EG_PATH_IGNORE)
					ignored = 1;
				else if (r->kind == EG_PATH_WATCH)
					watched = 1;
			}
		}
	}

	return eg_scope_decide(canary, ignored, watched, cfg->nwatch, 1);
}

/* Next '/' component at *pos. 1 = got one, 0 = end, -1 = longer than 31. */
__attribute__((noinline)) static int eg_take_comp(char *s, __u32 slen, __u32 *pos,
						 char *out, __u8 *olen)
{
	__u32 i, p;
	__u8 n = 0;

	p = *pos;
	*olen = 0;
	if (p > 255)
		p = 255;
#pragma unroll
	for (i = 0; i < 4; i++) {
		if (p >= slen || p >= 256)
			break;
		if (s[p & 255] != '/')
			break;
		p++;
	}
	if (p >= slen || p >= 256 || s[p & 255] == '\0') {
		*pos = p;
		return 0;
	}
#pragma unroll
	for (i = 0; i < EG_SCOPE_COMP_MAX; i++) {
		char c;

		if (p >= slen || p >= 256)
			break;
		c = s[p & 255];
		if (c == '\0' || c == '/')
			break;
		out[i] = c;
		n++;
		p++;
	}
	if (p < slen && p < 256) {
		char c = s[p & 255];

		if (c != '\0' && c != '/')
			return -1;
	}
	*pos = p;
	*olen = n;
	return n ? 1 : 0;
}

/* 0 = absolute path fitted in EG_SCOPE_DEPTH, 1 = past the cap (fail open),
 * -1 = unreadable. Components are root-first in w.
 */
__attribute__((noinline)) static int eg_parse_abs(struct eg_path_scratch *b,
						 long nlen)
{
	__u32 pos = 0, slen;
	int rc;
	__u8 olen = 0;
	struct eg_walk *w;

	if (!b)
		return -1;
	w = &b->w;
	__builtin_memset(w, 0, sizeof(*w));
	if (nlen <= 1)
		return -1;
	if (nlen > 256)
		nlen = 256;
	slen = (__u32)(nlen - 1);

#define EG_ONE(idx)                                                            \
	rc = eg_take_comp(b->s, slen, &pos, w->comp[idx], &olen);              \
	if (rc < 0)                                                            \
		return -1;                                                     \
	if (rc == 0) {                                                         \
		w->from_root = 1;                                              \
		return 0;                                                      \
	}                                                                      \
	w->len[idx] = olen;                                                    \
	w->n = (idx) + 1;

	EG_ONE(0)
	EG_ONE(1)
	EG_ONE(2)
	EG_ONE(3)
	EG_ONE(4)
	EG_ONE(5)
	EG_ONE(6)
	EG_ONE(7)
#undef EG_ONE
	rc = eg_take_comp(b->s, slen, &pos, w->comp[0], &olen);
	if (rc < 0)
		return -1;
	if (rc == 1) {
		w->from_root = 0;
		return 1;
	}
	w->from_root = 1;
	return 0;
}

static __always_inline void eg_note_drop(void)
{
	__u32 key = 0;
	__u64 *p = bpf_map_lookup_elem(&event_drops, &key);

	if (p)
		__sync_fetch_and_add(p, 1);
}

/* Mount-aware absolute path. bpf_d_path is allowlisted on
 * security_file_permission and not on fentry/vfs_write, so the verdict is
 * cached here and vfs_write only looks it up. A miss fails open.
 */
SEC("fentry/security_file_permission")
int BPF_PROG(eg_file_permission, struct file *file, int mask)
{
	const struct eg_scope_cfg *scope;
	struct eg_path_scratch *b;
	struct inode___eg *inode;
	struct super_block___eg *sb;
	struct eg_verdict_key vk = {};
	struct eg_verdict vv = {};
	__u32 zero = 0;
	long n;
	int pr;
	umode_t mode;

	scope = get_scope_cfg();
	if (!scope || !scope->path_filter)
		return 0;
	if (!file || !(mask & (MAY_WRITE | MAY_APPEND)))
		return 0;
	inode = BPF_CORE_READ(file, f_inode);
	if (!inode)
		return 0;
	mode = BPF_CORE_READ(inode, i_mode);
	if ((mode & S_IFMT) != S_IFREG)
		return 0;
	vk.ino = BPF_CORE_READ(inode, i_ino);
	sb = BPF_CORE_READ(inode, i_sb);
	if (sb)
		vk.dev = BPF_CORE_READ(sb, s_dev);
	if (bpf_map_lookup_elem(&path_verdict, &vk))
		return 0;
	b = bpf_map_lookup_elem(&path_scratch, &zero);
	if (!b) {
		vv.keep = 1;
		bpf_map_update_elem(&path_verdict, &vk, &vv, BPF_ANY);
		return 0;
	}
	n = bpf_d_path(&file->f_path, b->s, sizeof(b->s));
	pr = eg_parse_abs(b, n);
	if (pr > 0) {
		vv.keep = 1;
		vv.capped = 1;
	} else if (pr < 0) {
		vv.keep = 1;
	} else {
		eg_walk_hash(&b->w);
		vv.keep = eg_rules_keep(&b->w) ? 1 : 0;
	}
	bpf_map_update_elem(&path_verdict, &vk, &vv, BPF_ANY);
	return 0;
}

/* IGNORE drops the write. NOFREEZE is reported via *nofreeze_out. */
__attribute__((noinline)) static int eg_proc_decide(__u32 tgid, __u8 *nofreeze_out)
{
	const struct eg_scope_cfg *cfg;
	char comm[EG_COMM_LEN];
	__u32 zero = 0;
	int kind = EG_PROC_TRACK;
	__u32 exe_kind = EG_PROC_TRACK;
	__u64 cg = 0;
	int have_cg = 0;

	if (nofreeze_out)
		*nofreeze_out = 0;
	cfg = bpf_map_lookup_elem(&scope_cfg, &zero);
	if (!cfg || cfg->nproc == 0)
		return EG_PROC_TRACK;

	bpf_get_current_comm(&comm, sizeof(comm));
	if (cfg->check_cgroup) {
		cg = bpf_get_current_cgroup_id();
		have_cg = 1;
	}

	if (cfg->check_exe) {
		__u32 *cached = bpf_map_lookup_elem(&proc_exe_cache, &tgid);

		if (cached) {
			exe_kind = *cached;
		} else {
			struct eg_walk_scratch *sc;
			struct task_struct___eg *task;
			struct mm_struct___eg *mm;
			struct file___eg *exe;
			struct dentry___eg *edent;
			__u32 store = EG_PROC_TRACK;

			sc = bpf_map_lookup_elem(&walk_scratch, &zero);
			task = (struct task_struct___eg *)bpf_get_current_task();
			mm = task ? BPF_CORE_READ(task, mm) : NULL;
			exe = mm ? BPF_CORE_READ(mm, exe_file) : NULL;
			edent = exe ? BPF_CORE_READ(exe, f_path.dentry) : NULL;
			if (sc && edent) {
				eg_fill_walk(edent, sc);
				eg_walk_hash(&sc->root);
{
				__u32 rk;
				rk = 0;
				if (cfg->nproc > 0) {
					struct eg_proc_rule *r = bpf_map_lookup_elem(&proc_rules, &rk);
					struct eg_apply_args aa;
					int add;

					if (r && r->has_exe) {
						__builtin_memset(&aa, 0, sizeof(aa));
						aa.r = r;
						aa.comm = comm;
						aa.exe = &sc->root;
						aa.have_exe = 1;
						add = eg_proc_applies(&aa);
						store = (__u32)eg_proc_combine(store, add);
					}
				}
				rk = 1;
				if (cfg->nproc > 1) {
					struct eg_proc_rule *r = bpf_map_lookup_elem(&proc_rules, &rk);
					struct eg_apply_args aa;
					int add;

					if (r && r->has_exe) {
						__builtin_memset(&aa, 0, sizeof(aa));
						aa.r = r;
						aa.comm = comm;
						aa.exe = &sc->root;
						aa.have_exe = 1;
						add = eg_proc_applies(&aa);
						store = (__u32)eg_proc_combine(store, add);
					}
				}
				rk = 2;
				if (cfg->nproc > 2) {
					struct eg_proc_rule *r = bpf_map_lookup_elem(&proc_rules, &rk);
					struct eg_apply_args aa;
					int add;

					if (r && r->has_exe) {
						__builtin_memset(&aa, 0, sizeof(aa));
						aa.r = r;
						aa.comm = comm;
						aa.exe = &sc->root;
						aa.have_exe = 1;
						add = eg_proc_applies(&aa);
						store = (__u32)eg_proc_combine(store, add);
					}
				}
				rk = 3;
				if (cfg->nproc > 3) {
					struct eg_proc_rule *r = bpf_map_lookup_elem(&proc_rules, &rk);
					struct eg_apply_args aa;
					int add;

					if (r && r->has_exe) {
						__builtin_memset(&aa, 0, sizeof(aa));
						aa.r = r;
						aa.comm = comm;
						aa.exe = &sc->root;
						aa.have_exe = 1;
						add = eg_proc_applies(&aa);
						store = (__u32)eg_proc_combine(store, add);
					}
				}
				rk = 4;
				if (cfg->nproc > 4) {
					struct eg_proc_rule *r = bpf_map_lookup_elem(&proc_rules, &rk);
					struct eg_apply_args aa;
					int add;

					if (r && r->has_exe) {
						__builtin_memset(&aa, 0, sizeof(aa));
						aa.r = r;
						aa.comm = comm;
						aa.exe = &sc->root;
						aa.have_exe = 1;
						add = eg_proc_applies(&aa);
						store = (__u32)eg_proc_combine(store, add);
					}
				}
				rk = 5;
				if (cfg->nproc > 5) {
					struct eg_proc_rule *r = bpf_map_lookup_elem(&proc_rules, &rk);
					struct eg_apply_args aa;
					int add;

					if (r && r->has_exe) {
						__builtin_memset(&aa, 0, sizeof(aa));
						aa.r = r;
						aa.comm = comm;
						aa.exe = &sc->root;
						aa.have_exe = 1;
						add = eg_proc_applies(&aa);
						store = (__u32)eg_proc_combine(store, add);
					}
				}
				rk = 6;
				if (cfg->nproc > 6) {
					struct eg_proc_rule *r = bpf_map_lookup_elem(&proc_rules, &rk);
					struct eg_apply_args aa;
					int add;

					if (r && r->has_exe) {
						__builtin_memset(&aa, 0, sizeof(aa));
						aa.r = r;
						aa.comm = comm;
						aa.exe = &sc->root;
						aa.have_exe = 1;
						add = eg_proc_applies(&aa);
						store = (__u32)eg_proc_combine(store, add);
					}
				}
				rk = 7;
				if (cfg->nproc > 7) {
					struct eg_proc_rule *r = bpf_map_lookup_elem(&proc_rules, &rk);
					struct eg_apply_args aa;
					int add;

					if (r && r->has_exe) {
						__builtin_memset(&aa, 0, sizeof(aa));
						aa.r = r;
						aa.comm = comm;
						aa.exe = &sc->root;
						aa.have_exe = 1;
						add = eg_proc_applies(&aa);
						store = (__u32)eg_proc_combine(store, add);
					}
				}
				rk = 8;
				if (cfg->nproc > 8) {
					struct eg_proc_rule *r = bpf_map_lookup_elem(&proc_rules, &rk);
					struct eg_apply_args aa;
					int add;

					if (r && r->has_exe) {
						__builtin_memset(&aa, 0, sizeof(aa));
						aa.r = r;
						aa.comm = comm;
						aa.exe = &sc->root;
						aa.have_exe = 1;
						add = eg_proc_applies(&aa);
						store = (__u32)eg_proc_combine(store, add);
					}
				}
				rk = 9;
				if (cfg->nproc > 9) {
					struct eg_proc_rule *r = bpf_map_lookup_elem(&proc_rules, &rk);
					struct eg_apply_args aa;
					int add;

					if (r && r->has_exe) {
						__builtin_memset(&aa, 0, sizeof(aa));
						aa.r = r;
						aa.comm = comm;
						aa.exe = &sc->root;
						aa.have_exe = 1;
						add = eg_proc_applies(&aa);
						store = (__u32)eg_proc_combine(store, add);
					}
				}
				rk = 10;
				if (cfg->nproc > 10) {
					struct eg_proc_rule *r = bpf_map_lookup_elem(&proc_rules, &rk);
					struct eg_apply_args aa;
					int add;

					if (r && r->has_exe) {
						__builtin_memset(&aa, 0, sizeof(aa));
						aa.r = r;
						aa.comm = comm;
						aa.exe = &sc->root;
						aa.have_exe = 1;
						add = eg_proc_applies(&aa);
						store = (__u32)eg_proc_combine(store, add);
					}
				}
				rk = 11;
				if (cfg->nproc > 11) {
					struct eg_proc_rule *r = bpf_map_lookup_elem(&proc_rules, &rk);
					struct eg_apply_args aa;
					int add;

					if (r && r->has_exe) {
						__builtin_memset(&aa, 0, sizeof(aa));
						aa.r = r;
						aa.comm = comm;
						aa.exe = &sc->root;
						aa.have_exe = 1;
						add = eg_proc_applies(&aa);
						store = (__u32)eg_proc_combine(store, add);
					}
				}
				rk = 12;
				if (cfg->nproc > 12) {
					struct eg_proc_rule *r = bpf_map_lookup_elem(&proc_rules, &rk);
					struct eg_apply_args aa;
					int add;

					if (r && r->has_exe) {
						__builtin_memset(&aa, 0, sizeof(aa));
						aa.r = r;
						aa.comm = comm;
						aa.exe = &sc->root;
						aa.have_exe = 1;
						add = eg_proc_applies(&aa);
						store = (__u32)eg_proc_combine(store, add);
					}
				}
				rk = 13;
				if (cfg->nproc > 13) {
					struct eg_proc_rule *r = bpf_map_lookup_elem(&proc_rules, &rk);
					struct eg_apply_args aa;
					int add;

					if (r && r->has_exe) {
						__builtin_memset(&aa, 0, sizeof(aa));
						aa.r = r;
						aa.comm = comm;
						aa.exe = &sc->root;
						aa.have_exe = 1;
						add = eg_proc_applies(&aa);
						store = (__u32)eg_proc_combine(store, add);
					}
				}
				rk = 14;
				if (cfg->nproc > 14) {
					struct eg_proc_rule *r = bpf_map_lookup_elem(&proc_rules, &rk);
					struct eg_apply_args aa;
					int add;

					if (r && r->has_exe) {
						__builtin_memset(&aa, 0, sizeof(aa));
						aa.r = r;
						aa.comm = comm;
						aa.exe = &sc->root;
						aa.have_exe = 1;
						add = eg_proc_applies(&aa);
						store = (__u32)eg_proc_combine(store, add);
					}
				}
				rk = 15;
				if (cfg->nproc > 15) {
					struct eg_proc_rule *r = bpf_map_lookup_elem(&proc_rules, &rk);
					struct eg_apply_args aa;
					int add;

					if (r && r->has_exe) {
						__builtin_memset(&aa, 0, sizeof(aa));
						aa.r = r;
						aa.comm = comm;
						aa.exe = &sc->root;
						aa.have_exe = 1;
						add = eg_proc_applies(&aa);
						store = (__u32)eg_proc_combine(store, add);
					}
				}
				}

			}
			bpf_map_update_elem(&proc_exe_cache, &tgid, &store,
					    BPF_ANY);
			exe_kind = store;
		}
	}

	kind = eg_proc_combine(kind, (int)exe_kind);
{
		__u32 rk;
		rk = 0;
		if (cfg->nproc > 0) {
			struct eg_proc_rule *r = bpf_map_lookup_elem(&proc_rules, &rk);
			struct eg_apply_args aa;
			int add;

			if (r && !r->has_exe) {
				__builtin_memset(&aa, 0, sizeof(aa));
				aa.r = r;
				aa.comm = comm;
				aa.cg = cg;
				aa.have_cg = have_cg ? 1 : 0;
				add = eg_proc_applies(&aa);
				kind = eg_proc_combine(kind, add);
			}
		}
		rk = 1;
		if (cfg->nproc > 1) {
			struct eg_proc_rule *r = bpf_map_lookup_elem(&proc_rules, &rk);
			struct eg_apply_args aa;
			int add;

			if (r && !r->has_exe) {
				__builtin_memset(&aa, 0, sizeof(aa));
				aa.r = r;
				aa.comm = comm;
				aa.cg = cg;
				aa.have_cg = have_cg ? 1 : 0;
				add = eg_proc_applies(&aa);
				kind = eg_proc_combine(kind, add);
			}
		}
		rk = 2;
		if (cfg->nproc > 2) {
			struct eg_proc_rule *r = bpf_map_lookup_elem(&proc_rules, &rk);
			struct eg_apply_args aa;
			int add;

			if (r && !r->has_exe) {
				__builtin_memset(&aa, 0, sizeof(aa));
				aa.r = r;
				aa.comm = comm;
				aa.cg = cg;
				aa.have_cg = have_cg ? 1 : 0;
				add = eg_proc_applies(&aa);
				kind = eg_proc_combine(kind, add);
			}
		}
		rk = 3;
		if (cfg->nproc > 3) {
			struct eg_proc_rule *r = bpf_map_lookup_elem(&proc_rules, &rk);
			struct eg_apply_args aa;
			int add;

			if (r && !r->has_exe) {
				__builtin_memset(&aa, 0, sizeof(aa));
				aa.r = r;
				aa.comm = comm;
				aa.cg = cg;
				aa.have_cg = have_cg ? 1 : 0;
				add = eg_proc_applies(&aa);
				kind = eg_proc_combine(kind, add);
			}
		}
		rk = 4;
		if (cfg->nproc > 4) {
			struct eg_proc_rule *r = bpf_map_lookup_elem(&proc_rules, &rk);
			struct eg_apply_args aa;
			int add;

			if (r && !r->has_exe) {
				__builtin_memset(&aa, 0, sizeof(aa));
				aa.r = r;
				aa.comm = comm;
				aa.cg = cg;
				aa.have_cg = have_cg ? 1 : 0;
				add = eg_proc_applies(&aa);
				kind = eg_proc_combine(kind, add);
			}
		}
		rk = 5;
		if (cfg->nproc > 5) {
			struct eg_proc_rule *r = bpf_map_lookup_elem(&proc_rules, &rk);
			struct eg_apply_args aa;
			int add;

			if (r && !r->has_exe) {
				__builtin_memset(&aa, 0, sizeof(aa));
				aa.r = r;
				aa.comm = comm;
				aa.cg = cg;
				aa.have_cg = have_cg ? 1 : 0;
				add = eg_proc_applies(&aa);
				kind = eg_proc_combine(kind, add);
			}
		}
		rk = 6;
		if (cfg->nproc > 6) {
			struct eg_proc_rule *r = bpf_map_lookup_elem(&proc_rules, &rk);
			struct eg_apply_args aa;
			int add;

			if (r && !r->has_exe) {
				__builtin_memset(&aa, 0, sizeof(aa));
				aa.r = r;
				aa.comm = comm;
				aa.cg = cg;
				aa.have_cg = have_cg ? 1 : 0;
				add = eg_proc_applies(&aa);
				kind = eg_proc_combine(kind, add);
			}
		}
		rk = 7;
		if (cfg->nproc > 7) {
			struct eg_proc_rule *r = bpf_map_lookup_elem(&proc_rules, &rk);
			struct eg_apply_args aa;
			int add;

			if (r && !r->has_exe) {
				__builtin_memset(&aa, 0, sizeof(aa));
				aa.r = r;
				aa.comm = comm;
				aa.cg = cg;
				aa.have_cg = have_cg ? 1 : 0;
				add = eg_proc_applies(&aa);
				kind = eg_proc_combine(kind, add);
			}
		}
		rk = 8;
		if (cfg->nproc > 8) {
			struct eg_proc_rule *r = bpf_map_lookup_elem(&proc_rules, &rk);
			struct eg_apply_args aa;
			int add;

			if (r && !r->has_exe) {
				__builtin_memset(&aa, 0, sizeof(aa));
				aa.r = r;
				aa.comm = comm;
				aa.cg = cg;
				aa.have_cg = have_cg ? 1 : 0;
				add = eg_proc_applies(&aa);
				kind = eg_proc_combine(kind, add);
			}
		}
		rk = 9;
		if (cfg->nproc > 9) {
			struct eg_proc_rule *r = bpf_map_lookup_elem(&proc_rules, &rk);
			struct eg_apply_args aa;
			int add;

			if (r && !r->has_exe) {
				__builtin_memset(&aa, 0, sizeof(aa));
				aa.r = r;
				aa.comm = comm;
				aa.cg = cg;
				aa.have_cg = have_cg ? 1 : 0;
				add = eg_proc_applies(&aa);
				kind = eg_proc_combine(kind, add);
			}
		}
		rk = 10;
		if (cfg->nproc > 10) {
			struct eg_proc_rule *r = bpf_map_lookup_elem(&proc_rules, &rk);
			struct eg_apply_args aa;
			int add;

			if (r && !r->has_exe) {
				__builtin_memset(&aa, 0, sizeof(aa));
				aa.r = r;
				aa.comm = comm;
				aa.cg = cg;
				aa.have_cg = have_cg ? 1 : 0;
				add = eg_proc_applies(&aa);
				kind = eg_proc_combine(kind, add);
			}
		}
		rk = 11;
		if (cfg->nproc > 11) {
			struct eg_proc_rule *r = bpf_map_lookup_elem(&proc_rules, &rk);
			struct eg_apply_args aa;
			int add;

			if (r && !r->has_exe) {
				__builtin_memset(&aa, 0, sizeof(aa));
				aa.r = r;
				aa.comm = comm;
				aa.cg = cg;
				aa.have_cg = have_cg ? 1 : 0;
				add = eg_proc_applies(&aa);
				kind = eg_proc_combine(kind, add);
			}
		}
		rk = 12;
		if (cfg->nproc > 12) {
			struct eg_proc_rule *r = bpf_map_lookup_elem(&proc_rules, &rk);
			struct eg_apply_args aa;
			int add;

			if (r && !r->has_exe) {
				__builtin_memset(&aa, 0, sizeof(aa));
				aa.r = r;
				aa.comm = comm;
				aa.cg = cg;
				aa.have_cg = have_cg ? 1 : 0;
				add = eg_proc_applies(&aa);
				kind = eg_proc_combine(kind, add);
			}
		}
		rk = 13;
		if (cfg->nproc > 13) {
			struct eg_proc_rule *r = bpf_map_lookup_elem(&proc_rules, &rk);
			struct eg_apply_args aa;
			int add;

			if (r && !r->has_exe) {
				__builtin_memset(&aa, 0, sizeof(aa));
				aa.r = r;
				aa.comm = comm;
				aa.cg = cg;
				aa.have_cg = have_cg ? 1 : 0;
				add = eg_proc_applies(&aa);
				kind = eg_proc_combine(kind, add);
			}
		}
		rk = 14;
		if (cfg->nproc > 14) {
			struct eg_proc_rule *r = bpf_map_lookup_elem(&proc_rules, &rk);
			struct eg_apply_args aa;
			int add;

			if (r && !r->has_exe) {
				__builtin_memset(&aa, 0, sizeof(aa));
				aa.r = r;
				aa.comm = comm;
				aa.cg = cg;
				aa.have_cg = have_cg ? 1 : 0;
				add = eg_proc_applies(&aa);
				kind = eg_proc_combine(kind, add);
			}
		}
		rk = 15;
		if (cfg->nproc > 15) {
			struct eg_proc_rule *r = bpf_map_lookup_elem(&proc_rules, &rk);
			struct eg_apply_args aa;
			int add;

			if (r && !r->has_exe) {
				__builtin_memset(&aa, 0, sizeof(aa));
				aa.r = r;
				aa.comm = comm;
				aa.cg = cg;
				aa.have_cg = have_cg ? 1 : 0;
				add = eg_proc_applies(&aa);
				kind = eg_proc_combine(kind, add);
			}
		}
	}

	if (nofreeze_out && kind == EG_PROC_NOFREEZE)
		*nofreeze_out = 1;
	return kind;
}

struct eg_note_args {
	struct tgid_window *w;
	const __u8 *sample;
	__u64 ino;
	__u32 dev;
	__u32 n;
	__u16 mbit;
};

__attribute__((noinline)) static void eg_note_magic(struct eg_note_args *a)
{
	struct eg_magic_key key = {};
	struct eg_magic_val *v;
	struct eg_magic_val nv = {};
	struct eg_magic_decision d;
	const struct eg_scope_cfg *cfg;
	__u32 zero = 0;
	__u16 high = EG_MAGIC_HIGH_MBIT;
	__u8 prev = 0;
	int have = 0;

	if (!a || !a->w || !a->sample)
		return;
	cfg = bpf_map_lookup_elem(&scope_cfg, &zero);
	if (cfg && cfg->magic_high_mbit)
		high = cfg->magic_high_mbit;
	key.ino = a->ino;
	key.dev = a->dev;
	v = bpf_map_lookup_elem(&magic_cache, &key);
	if (v) {
		prev = v->type;
		have = 1;
	}
	eg_magic_decide(prev, have, a->sample, a->n, a->mbit, high, &d);
	if (d.flip) {
		a->w->magic_flips++;
		a->w->magic_from = prev;
		a->w->magic_to = d.now;
		a->w->magic_ino = a->ino;
	}
	if (d.update) {
		nv.type = d.new_type;
		bpf_map_update_elem(&magic_cache, &key, &nv, BPF_ANY);
	}
}

static __always_inline void emit_window(struct tgid_window *w)
{
	struct entropy_event *e;
	__u32 i;

	if (!w || w->writes == 0)
		return;

	e = bpf_ringbuf_reserve(&events, sizeof(*e), 0);
	if (!e) {
		eg_note_drop();
		return;
	}

	e->ktime_ns = w->start_ns;
	e->window_ns = get_window_ns();
	e->bytes = w->bytes;
	e->writes = w->writes;
	e->unique_inodes = w->unique_inodes;
	e->pid = w->pid;
	e->tgid = w->tgid;
	e->uid = w->uid;
	e->entropy_max_mbit = w->entropy_max_mbit;
	if (w->samples)
		e->entropy_mean_mbit = (__u16)(w->entropy_sum_mbit / w->samples);
	else
		e->entropy_mean_mbit = 0;
	e->unique_capped = w->unique_capped;
	e->escalated = w->escalated;
	e->_pad = 0;
	e->samples = w->samples;
	e->magic_ino = w->magic_ino;
	e->magic_flips = w->magic_flips;
	e->magic_from = w->magic_from;
	e->magic_to = w->magic_to;
	e->nofreeze = w->nofreeze;
	e->_pad2 = 0;
	bpf_for(i, 0, ENTROPY_COMM_LEN)
		e->comm[i] = w->comm[i];

	bpf_ringbuf_submit(e, 0);
}

static __always_inline void window_reset(struct tgid_window *w, __u64 now)
{
	__u8 left = w->escalate_windows_left;

	if (left > 0)
		left--;
	w->start_ns = now;
	w->bytes = 0;
	w->entropy_sum_mbit = 0;
	w->writes = 0;
	w->unique_inodes = 0;
	w->samples = 0;
	w->entropy_max_mbit = 0;
	w->unique_capped = 0;
	w->emitted_hot = 0;
	w->escalate_windows_left = left;
	w->escalated = left > 0;
	w->nofreeze = 0;
	w->magic_flips = 0;
	w->magic_ino = 0;
	w->magic_from = 0;
	w->magic_to = 0;
	w->gen++;
	if (w->gen == 0)
		w->gen = 1;
}

static __always_inline void arm_timer(struct tgid_window *w);

static int on_window_timer(void *map, int *key, struct tgid_window *w)
{
	if (w)
		emit_window(w);
	if (w && w->escalate_windows_left > 1) {
		window_reset(w, bpf_ktime_get_ns());
		arm_timer(w);
		return 0;
	}
	if (map && key)
		bpf_map_delete_elem(map, key);
	return 0;
}

static __always_inline void arm_timer(struct tgid_window *w)
{
	__u64 wns = get_window_ns();

	bpf_timer_init(&w->timer, &windows, CLOCK_MONOTONIC);
	bpf_timer_set_callback(&w->timer, on_window_timer);
	bpf_timer_start(&w->timer, wns, 0);
}

static __always_inline struct tgid_window *window_get(__u32 tgid, __u64 now)
{
	struct tgid_window *w;
	struct tgid_window init = {};

	w = bpf_map_lookup_elem(&windows, &tgid);
	if (w)
		return w;

	init.tgid = tgid;
	init.start_ns = now;
	init.gen = 1;
	bpf_map_update_elem(&windows, &tgid, &init, BPF_NOEXIST);
	w = bpf_map_lookup_elem(&windows, &tgid);
	if (!w)
		return NULL;
	arm_timer(w);
	return w;
}

static __always_inline int note_inode(struct tgid_window *w, __u64 ino)
{
	struct seen_key k = {};
	__u8 one = 1;
	__u8 *found;

	k.tgid = w->tgid;
	k.gen = w->gen;
	k.ino = ino;
	found = bpf_map_lookup_elem(&seen_inodes, &k);
	if (found)
		return 0;
	if (bpf_map_update_elem(&seen_inodes, &k, &one, BPF_NOEXIST) == 0) {
		w->unique_inodes++;
		return 1;
	}
	w->unique_capped = 1;
	return 0;
}

static __always_inline void accumulate(struct tgid_window *w, __u32 pid,
				       __u32 uid, __u32 write_len, int sampled,
				       __u16 mbit)
{
	w->pid = pid;
	w->uid = uid;
	w->bytes += write_len;
	w->writes++;
	if (sampled) {
		w->samples++;
		w->entropy_sum_mbit += mbit;
		if (mbit > w->entropy_max_mbit)
			w->entropy_max_mbit = mbit;
	}
	if (w->writes == 1)
		bpf_get_current_comm(&w->comm, sizeof(w->comm));
}

SEC("fentry/vfs_write")
int BPF_PROG(entropy_vfs_write, struct file *file, const char *buf,
	     unsigned long count, loff_t *pos)
{
	struct file___eg *f = (struct file___eg *)file;
	struct inode___eg *inode;
	struct scratch *s;
	struct tgid_window *w;
	const struct entropy_sample_cfg *cfg;
	__u32 key = 0;
	__u32 *skip;
	__u64 pid_tgid;
	__u64 now;
	__u64 wns;
	__u64 ino;
	__u32 tgid;
	__u32 n;
	__u32 write_len;
	__u16 mbit = 0;
	__u16 escalate_mbit;
	__u32 dev = 0;
	int new_inode;
	int sampled;
	umode_t mode;
	const struct eg_scope_cfg *scope;
	__u8 nofreeze = 0;

	if (!f || !buf || count == 0)
		return 0;

	pid_tgid = bpf_get_current_pid_tgid();
	tgid = pid_tgid >> 32;
	skip = bpf_map_lookup_elem(&skip_tgid, &key);
	if (skip && *skip != 0 && *skip == tgid)
		return 0;

	scope = get_scope_cfg();
	if (scope && scope->nproc) {
		if (eg_proc_decide(tgid, &nofreeze) == EG_PROC_IGNORE)
			return 0;
	}

	inode = BPF_CORE_READ(f, f_inode);
	if (!inode)
		return 0;
	mode = BPF_CORE_READ(inode, i_mode);
	if ((mode & S_IFMT) != S_IFREG)
		return 0;

	write_len = count > 0xffffffffUL ? 0xffffffffU : (__u32)count;
	ino = BPF_CORE_READ(inode, i_ino);
	{
		struct super_block___eg *sb = BPF_CORE_READ(inode, i_sb);

		if (sb)
			dev = BPF_CORE_READ(sb, s_dev);
	}
	if (scope && scope->path_filter) {
		struct eg_verdict_key vk = {};
		struct eg_verdict *vv;

		vk.ino = ino;
		vk.dev = dev;
		vv = bpf_map_lookup_elem(&path_verdict, &vk);
		/* Miss: not yet resolved (open raced the write). Fail open. */
		if (vv && !vv->keep)
			return 0;
	}
	now = bpf_ktime_get_ns();
	wns = get_window_ns();

	w = window_get(tgid, now);
	if (!w)
		return 0;
	if (nofreeze)
		w->nofreeze = 1;

	if (w->writes && now > w->start_ns && now - w->start_ns >= wns) {
		emit_window(w);
		window_reset(w, now);
		arm_timer(w);
	}

	new_inode = note_inode(w, ino);
	cfg = get_sample_cfg();
	sampled = entropy_should_sample(cfg, w->writes, new_inode,
					w->unique_inodes, w->escalated);

	if (sampled) {
		s = bpf_map_lookup_elem(&scratch_map, &key);
		n = count > ENTROPY_SAMPLE_SIZE ? ENTROPY_SAMPLE_SIZE :
						  (__u32)count;
		if (!s || n == 0 || n > ENTROPY_SAMPLE_SIZE) {
			sampled = 0;
		} else {
			shannon_hist_clear(s->count);
			if (bpf_probe_read_user(s->sample, n, buf))
				sampled = 0;
			else {
				__s64 off = -1;

				shannon_hist_add(s->count, s->sample, n);
				mbit = shannon_mbit(s->count, n);
				/* Header only, and only bytes this sample already copied. */
				if (pos && n >= EG_MAGIC_MIN_LEN &&
				    bpf_probe_read_kernel(&off, sizeof(off), pos) == 0 &&
				    off == 0) {
					struct eg_note_args ma = {};

					ma.w = w;
					ma.sample = s->sample;
					ma.ino = ino;
					ma.dev = dev;
					ma.n = n;
					ma.mbit = mbit;
					eg_note_magic(&ma);
				}
			}
		}
	}

	accumulate(w, (__u32)pid_tgid, (__u32)bpf_get_current_uid_gid(),
		   write_len, sampled, mbit);

	escalate_mbit = cfg ? cfg->escalate_mbit : ENTROPY_DEFAULT_ESCALATE_MBIT;
	if (sampled && escalate_mbit && mbit >= escalate_mbit) {
		if (!w->escalated) {
			w->escalated = 1;
			w->escalate_windows_left = 2;
		}
		if (!w->emitted_hot) {
			emit_window(w);
			w->emitted_hot = 1;
		}
	}
	return 0;
}

/* Flush the last window when the thread-group leader exits so short-lived
 * writers (dd, tests) do not wait for the timer. */
SEC("tp_btf/sched_process_exit")
int BPF_PROG(entropy_task_exit, void *p)
{
	struct tgid_window *w;
	__u64 pid_tgid = bpf_get_current_pid_tgid();
	__u32 pid = (__u32)pid_tgid;
	__u32 tgid = pid_tgid >> 32;

	(void)p;
	if (pid != tgid)
		return 0;
	w = bpf_map_lookup_elem(&windows, &tgid);
	if (w) {
		emit_window(w);
		bpf_map_delete_elem(&windows, &tgid);
	}
	/* Userspace clears score and deny state. writes==0 and _pad2==1. */
	{
		struct entropy_event *e;

		e = bpf_ringbuf_reserve(&events, sizeof(*e), 0);
		if (!e) {
			eg_note_drop();
			return 0;
		}
		__builtin_memset(e, 0, sizeof(*e));
		e->ktime_ns = bpf_ktime_get_ns();
		e->tgid = tgid;
		e->pid = pid;
		e->_pad2 = 1;
		bpf_ringbuf_submit(e, 0);
	}
	return 0;
}
