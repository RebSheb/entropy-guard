// SPDX-License-Identifier: Dual MIT/GPL
/*
 * Log-only CO-RE probe: count every vfs_write, Shannon-sample a
 * configurable subset (default: first 2 writes, new inodes, every 16th),
 * escalate that tgid after a hot sample, emit one ring-buffer event per
 * tgid window (and immediately on first escalate).
 *
 * This object never returns -EPERM. Optional scoped deny lives in the
 * separate LSM object and stays off unless userspace arms it.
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
#include "proc.h"

char LICENSE[] SEC("license") = "Dual MIT/GPL";

static __always_inline void eg_proc_ensure(void);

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
	struct inode___eg *d_inode;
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

struct user_namespace___eg {
	struct user_namespace___eg *parent;
} __attribute__((preserve_access_index));

struct cred___eg {
	struct user_namespace___eg *user_ns;
} __attribute__((preserve_access_index));

struct task_struct___eg {
	struct mm_struct___eg *mm;
	struct cred___eg *real_cred;
	int pid;
	int tgid;
	struct task_struct___eg *real_parent;
	__u64 start_boottime;
	char comm[16];
} __attribute__((preserve_access_index));

struct linux_binprm___eg {
	const char *filename;
} __attribute__((preserve_access_index));

struct iovec___eg {
	void *iov_base;
	__u64 iov_len;
} __attribute__((preserve_access_index));

struct iov_iter___eg {
	__u8 iter_type;
	__u64 iov_offset;
	struct iovec___eg *__iov;
	void *ubuf;
	__u64 count;
} __attribute__((preserve_access_index));

struct iov_iter;

enum iter_type {
	ITER_UBUF = 0,
	ITER_IOVEC = 1,
	ITER_BVEC = 2,
	ITER_KVEC = 3,
	ITER_FOLIOQ = 4,
	ITER_XARRAY = 5,
	ITER_DISCARD = 6,
};

static __always_inline __u8 eg_in_userns(void)
{
	struct task_struct___eg *t = (void *)bpf_get_current_task_btf();
	struct user_namespace___eg *ns;

	if (!t)
		return 0;
	if (!bpf_core_field_exists(t->real_cred))
		return 0;
	ns = BPF_CORE_READ(t, real_cred, user_ns);
	if (!ns)
		return 0;
	return BPF_CORE_READ(ns, parent) ? 1 : 0;
}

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
	__u64 cgroup_id;
	__u64 last_ino;
	__u32 last_dev;
	__u8 in_userns;
	__u8 _pad_id[3];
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
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, EG_INO_RULES);
	__type(key, struct eg_ino_key);
	__type(value, __u8);
} ino_rules SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_LRU_HASH);
	__uint(max_entries, 128);
	__type(key, struct eg_ino_key);
	__type(value, __u32);
} canary_writer SEC(".maps");

/* pid_tgid while inside fentry/vfs_write, so a nested vfs_iter_write is not counted twice. */
struct {
	__uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, __u64);
} vfs_write_owner SEC(".maps");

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

/* Binary, parent, and start time keyed by tgid. Filled on fork/exec. */
struct {
	__uint(type, BPF_MAP_TYPE_LRU_HASH);
	__uint(max_entries, EG_PROC_MAP_ENTRIES);
	__type(key, __u32);
	__type(value, struct eg_proc_ident);
} proc_ident SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, struct eg_walk_scratch);
} walk_scratch SEC(".maps");

/* parent_* changes on rename, so a cached keep/drop is not reused after a move. */
struct eg_verdict_key {
	__u64 ino;
	__u64 parent_ino;
	__u32 dev;
	__u32 parent_dev;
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

__attribute__((noinline)) static void eg_copy_comp(char *dst, const char *src)
{
	__u8 k;

#pragma unroll
	for (k = 0; k < EG_SCOPE_COMP_LEN; k++)
		dst[k] = src[k];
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
		eg_copy_comp(leaf->comp[i], sc->name);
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
			if ((__u8)(i + j + 1) != leaf->n)
				continue;
			eg_copy_comp(sc->root.comp[j], leaf->comp[i]);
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


static __always_inline void eg_note_drop(void)
{
	__u32 key = 0;
	__u64 *p = bpf_map_lookup_elem(&event_drops, &key);

	if (p)
		__sync_fetch_and_add(p, 1);
}

struct eg_step {
	struct dentry___eg *cur;
	__u64 ino0;
	__u32 dev0;
	int canary;
	int ignored;
	int watched;
	__u64 stop_ino;
	__u32 stop_dev;
	__u8 stopped; /* d_parent == dentry: superblock or mount root */
	__u8 file_canary;
};

/* One ancestor per bpf_loop trip. The body is verified once, so clang 18–21
 * stay under the 1M instruction budget that the unrolled path-rule checks blew.
 * A walk that stops before a root with no match fails open.
 */
static long eg_anc_step(__u32 idx, void *ctx)
{
	struct eg_step *s = ctx;
	struct dentry___eg *cur, *parent;
	struct inode___eg *inode;
	struct eg_ino_key key = {};
	__u8 *kind;

	if (!s || !s->cur)
		return 1;
	cur = s->cur;
	inode = BPF_CORE_READ(cur, d_inode);
	if (inode) {
		key.ino = BPF_CORE_READ(inode, i_ino);
		key.dev = (__u32)BPF_CORE_READ(inode, i_sb, s_dev);
		if (idx == 0) {
			s->ino0 = key.ino;
			s->dev0 = key.dev;
		}
		kind = bpf_map_lookup_elem(&ino_rules, &key);
		if (kind) {
			if (*kind == EG_PATH_CANARY) {
				s->canary = 1;
				if (idx == 0)
					s->file_canary = 1;
			} else if (*kind == EG_PATH_IGNORE)
				s->ignored = 1;
			else if (*kind == EG_PATH_WATCH)
				s->watched = 1;
		}
	}
	parent = BPF_CORE_READ(cur, d_parent);
	if (!parent || parent == cur) {
		s->stopped = 1;
		s->stop_ino = key.ino;
		s->stop_dev = key.dev;
		s->cur = NULL;
		return 1;
	}
	s->cur = parent;
	return 0;
}

static __always_inline void eg_fill_verdict_key(struct file___eg *f,
						struct eg_verdict_key *vk)
{
	struct dentry___eg *dent, *par;
	struct inode___eg *inode, *pi;
	struct super_block___eg *sb;

	if (!f || !vk)
		return;
	inode = BPF_CORE_READ(f, f_inode);
	if (inode) {
		vk->ino = BPF_CORE_READ(inode, i_ino);
		sb = BPF_CORE_READ(inode, i_sb);
		if (sb)
			vk->dev = (__u32)BPF_CORE_READ(sb, s_dev);
	}
	dent = BPF_CORE_READ(f, f_path.dentry);
	par = dent ? BPF_CORE_READ(dent, d_parent) : NULL;
	pi = par ? BPF_CORE_READ(par, d_inode) : NULL;
	if (!pi)
		return;
	vk->parent_ino = BPF_CORE_READ(pi, i_ino);
	sb = BPF_CORE_READ(pi, i_sb);
	if (sb)
		vk->parent_dev = (__u32)BPF_CORE_READ(sb, s_dev);
}

/* Host dev+inode scope. bpf_d_path is writer-root-relative and is not used.
 * A miss, or a walk that does not reach the host `/` inode, fails open.
 * The cache key includes the parent inode, so a rename is walked again.
 */
SEC("fentry/security_file_permission")
int BPF_PROG(eg_file_permission, struct file *file, int mask)
{
	const struct eg_scope_cfg *scope;
	struct file___eg *f = (struct file___eg *)file;
	struct inode___eg *inode;
	struct eg_verdict_key vk = {};
	struct eg_verdict vv = {};
	struct eg_step step = {};
	int real_root;
	umode_t mode;

	scope = get_scope_cfg();
	if (!scope || !scope->ino_filter)
		return 0;
	if (!f || !(mask & (MAY_WRITE | MAY_APPEND)))
		return 0;
	inode = BPF_CORE_READ(f, f_inode);
	if (!inode)
		return 0;
	mode = BPF_CORE_READ(inode, i_mode);
	if ((mode & S_IFMT) != S_IFREG)
		return 0;
	eg_fill_verdict_key(f, &vk);
	if (bpf_map_lookup_elem(&path_verdict, &vk))
		return 0;

	step.cur = BPF_CORE_READ(f, f_path.dentry);
	bpf_loop(EG_WALK_DEPTH, eg_anc_step, &step, 0);
	if (step.file_canary) {
		struct eg_ino_key ck = {};
		__u32 tgid = bpf_get_current_pid_tgid() >> 32;

		ck.ino = step.ino0;
		ck.dev = step.dev0;
		bpf_map_update_elem(&canary_writer, &ck, &tgid, BPF_ANY);
	}
	real_root = step.stopped && scope->host_root_ino &&
		    step.stop_ino == scope->host_root_ino &&
		    step.stop_dev == scope->host_root_dev;
	if (!real_root && !step.canary && !step.ignored && !step.watched) {
		vv.keep = 1;
		vv.capped = 1;
	} else {
		vv.keep = eg_scope_decide(step.canary, step.ignored, step.watched,
					 scope->nwatch_ino, 1) ?
				  1 :
				  0;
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
	e->cgroup_id = w->cgroup_id;
	e->uid_ns = 0;
	e->in_userns = w->in_userns;
	e->_pad3[0] = 0;
	e->_pad3[1] = 0;
	e->_pad3[2] = 0;
	e->last_ino = w->last_ino;
	e->last_dev = w->last_dev;
	e->_pad4 = 0;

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
	w->last_ino = 0;
	w->last_dev = 0;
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

static __attribute__((always_inline)) int
eg_write_account(struct file *file, const char *buf, unsigned long count,
		 unsigned long sample_len, loff_t *pos)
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

	if (!f || count == 0)
		return 0;

	pid_tgid = bpf_get_current_pid_tgid();
	tgid = pid_tgid >> 32;
	skip = bpf_map_lookup_elem(&skip_tgid, &key);
	if (skip && *skip != 0 && *skip == tgid)
		return 0;
	eg_proc_ensure();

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
	if (scope && scope->ino_filter) {
		struct eg_verdict_key vk = {};
		struct eg_verdict *vv;

		eg_fill_verdict_key(f, &vk);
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
		n = sample_len > ENTROPY_SAMPLE_SIZE ? ENTROPY_SAMPLE_SIZE :
							    (__u32)sample_len;
		if (!s || !buf || n == 0 || n > ENTROPY_SAMPLE_SIZE) {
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

	w->cgroup_id = bpf_get_current_cgroup_id();
	w->in_userns = eg_in_userns();
	w->last_ino = ino;
	w->last_dev = dev;
	{
		struct eg_ino_key ck = {};
		__u8 *ckind;

		ck.ino = ino;
		ck.dev = dev;
		ckind = bpf_map_lookup_elem(&ino_rules, &ck);
		if (ckind && *ckind == EG_PATH_CANARY) {
			__u32 tw = tgid;

			bpf_map_update_elem(&canary_writer, &ck, &tw, BPF_ANY);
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

SEC("fentry/vfs_write")
int BPF_PROG(entropy_vfs_write, struct file *file, const char *buf,
	     unsigned long count, loff_t *pos)
{
	__u32 key = 0;
	__u64 id = bpf_get_current_pid_tgid();

	bpf_map_update_elem(&vfs_write_owner, &key, &id, BPF_ANY);
	return eg_write_account(file, buf, count, count, pos);
}

SEC("fexit/vfs_write")
int BPF_PROG(entropy_vfs_write_exit, struct file *file, const char *buf,
	     unsigned long count, loff_t *pos, long ret)
{
	__u32 key = 0;
	__u64 zero = 0;

	(void)file;
	(void)buf;
	(void)count;
	(void)pos;
	(void)ret;
	bpf_map_update_elem(&vfs_write_owner, &key, &zero, BPF_ANY);
	return 0;
}

SEC("fentry/vfs_iter_write")
int BPF_PROG(entropy_vfs_iter_write, struct file *file, struct iov_iter *iter,
	     loff_t *ppos, int flags)
{
	struct iov_iter___eg *it = (struct iov_iter___eg *)iter;
	__u32 key = 0;
	__u64 *owner;
	__u64 id = bpf_get_current_pid_tgid();
	__u8 typ;
	__u64 count, off, iov_len = 0;
	void *base = NULL;
	unsigned long total, sample_len = 0;
	__u64 avail = 0;

	(void)flags;
	owner = bpf_map_lookup_elem(&vfs_write_owner, &key);
	if (owner && *owner == id)
		return 0;
	if (!it)
		return 0;
	typ = BPF_CORE_READ(it, iter_type);
	count = BPF_CORE_READ(it, count);
	off = BPF_CORE_READ(it, iov_offset);
	if (!count)
		return 0;
	if (typ == bpf_core_enum_value(enum iter_type, ITER_IOVEC)) {
		struct iovec___eg *iov = BPF_CORE_READ(it, __iov);

		if (iov) {
			base = BPF_CORE_READ(iov, iov_base);
			iov_len = BPF_CORE_READ(iov, iov_len);
			if (base && off < iov_len) {
				base = (char *)base + off;
				avail = iov_len - off;
			} else
				base = NULL;
		}
	} else if (typ == bpf_core_enum_value(enum iter_type, ITER_UBUF)) {
		base = BPF_CORE_READ(it, ubuf);
		if (base) {
			base = (char *)base + off;
			avail = count;
		}
	}
	total = count > 0xffffffffULL ? 0xffffffffUL : (unsigned long)count;
	if (base && avail)
		sample_len = avail > 0xffffffffULL ? 0xffffffffUL :
						     (unsigned long)avail;
	return eg_write_account(file, base, total, sample_len, ppos);
}

static __always_inline void eg_copy_exe_from_task(struct task_struct___eg *t,
						char *dst)
{
	struct mm_struct___eg *mm;
	struct file___eg *exe;
	struct dentry___eg *dent;
	const unsigned char *name;

	if (!dst)
		return;
	dst[0] = 0;
	if (!t)
		return;
	mm = BPF_CORE_READ(t, mm);
	exe = mm ? BPF_CORE_READ(mm, exe_file) : NULL;
	dent = exe ? BPF_CORE_READ(exe, f_path.dentry) : NULL;
	name = dent ? BPF_CORE_READ(dent, d_name.name) : NULL;
	if (name)
		bpf_probe_read_kernel_str(dst, EG_PROC_EXE_LEN, name);
}

static __always_inline void eg_proc_fill_task(struct eg_proc_ident *id,
					     struct task_struct___eg *t)
{
	struct task_struct___eg *parent;

	if (!id || !t)
		return;
	id->tgid = (__u32)BPF_CORE_READ(t, tgid);
	id->uid = (__u32)bpf_get_current_uid_gid();
	parent = BPF_CORE_READ(t, real_parent);
	id->ppid = parent ? (__u32)BPF_CORE_READ(parent, tgid) : 0;
	if (bpf_core_field_exists(t->start_boottime))
		id->start_ns = BPF_CORE_READ(t, start_boottime);
	else
		id->start_ns = bpf_ktime_get_ns();
	id->seen_ns = bpf_ktime_get_ns();
	id->exited = 0;
	bpf_probe_read_kernel_str(id->comm, sizeof(id->comm), t->comm);
}

static __always_inline void eg_proc_store(struct eg_proc_ident *id)
{
	__u32 tgid;

	if (!id || id->tgid == 0)
		return;
	tgid = id->tgid;
	bpf_map_update_elem(&proc_ident, &tgid, id, BPF_ANY);
}

/* First write from a process that exec'd before attach still gets a slot.
 * A tombstone is not a live slot: tgid reuse must replace the old ident.
 */
static __always_inline void eg_proc_ensure(void)
{
	struct task_struct___eg *t;
	struct eg_proc_ident id = {};
	struct eg_proc_ident *prev;
	__u32 tgid = bpf_get_current_pid_tgid() >> 32;

	if (tgid == 0)
		return;
	prev = bpf_map_lookup_elem(&proc_ident, &tgid);
	if (prev && !prev->exited)
		return;
	t = (struct task_struct___eg *)bpf_get_current_task_btf();
	if (!t)
		return;
	eg_proc_fill_task(&id, t);
	eg_copy_exe_from_task(t, id.exe);
	eg_proc_store(&id);
}

/* Record parent and start time at fork. Exe is copied from the parent until exec. */
SEC("tp_btf/sched_process_fork")
int BPF_PROG(entropy_task_fork, struct task_struct *parent,
	     struct task_struct *child)
{
	struct task_struct___eg *p = (struct task_struct___eg *)parent;
	struct task_struct___eg *c = (struct task_struct___eg *)child;
	struct eg_proc_ident id = {};
	struct eg_proc_ident *prev;
	__u32 ptgid, ctgid, cpid;

	if (!c)
		return 0;
	cpid = (__u32)BPF_CORE_READ(c, pid);
	ctgid = (__u32)BPF_CORE_READ(c, tgid);
	if (cpid == 0 || cpid != ctgid)
		return 0;
	ptgid = p ? (__u32)BPF_CORE_READ(p, tgid) : 0;
	prev = ptgid ? bpf_map_lookup_elem(&proc_ident, &ptgid) : NULL;
	if (prev)
		id = *prev;
	eg_proc_fill_task(&id, c);
	id.ppid = ptgid;
	id.from_exec = 0;
	if (prev && prev->exe[0])
		__builtin_memcpy(id.exe, prev->exe, EG_PROC_EXE_LEN);
	else
		eg_copy_exe_from_task(c, id.exe);
	eg_proc_store(&id);
	return 0;
}

/* Binary path is taken here so later allowlists and logs are not /proc-only. */
SEC("tp_btf/sched_process_exec")
int BPF_PROG(entropy_task_exec, struct task_struct *p, int old_pid,
	     struct linux_binprm *bprm)
{
	struct task_struct___eg *t = (struct task_struct___eg *)p;
	struct linux_binprm___eg *bp = (struct linux_binprm___eg *)bprm;
	struct eg_proc_ident id = {};
	struct eg_proc_ident *prev;
	const char *filename;
	__u32 tgid;

	(void)old_pid;
	if (!t)
		return 0;
	tgid = (__u32)BPF_CORE_READ(t, tgid);
	if (tgid == 0)
		return 0;
	prev = bpf_map_lookup_elem(&proc_ident, &tgid);
	if (prev)
		id = *prev;
	eg_proc_fill_task(&id, t);
	id.from_exec = 1;
	filename = bp ? BPF_CORE_READ(bp, filename) : NULL;
	if (filename)
		bpf_probe_read_kernel_str(id.exe, sizeof(id.exe), filename);
	if (!id.exe[0] || id.exe[0] != '/')
		eg_copy_exe_from_task(t, id.exe);
	eg_proc_store(&id);
	return 0;
}

/* bpf_get_current_pid_tgid is the init-namespace tgid. Userspace getpid()
 * can differ in a pid namespace; skip_tgid must use this value.
 */
SEC("syscall")
int entropy_kernel_tgid(void *ctx)
{
	(void)ctx;
	return (int)(bpf_get_current_pid_tgid() >> 32);
}

/* Flush the last window when the thread-group leader exits so short-lived
 * writers (dd, tests) do not wait for the timer. */
SEC("tp_btf/sched_process_exit")
int BPF_PROG(entropy_task_exit, void *p)
{
	struct tgid_window *w;
	struct eg_proc_ident *ident;
	__u64 pid_tgid = bpf_get_current_pid_tgid();
	__u32 pid = (__u32)pid_tgid;
	__u32 tgid = pid_tgid >> 32;

	(void)p;
	if (pid != tgid)
		return 0;
	ident = bpf_map_lookup_elem(&proc_ident, &tgid);
	if (ident) {
		ident->exited = 1;
		ident->seen_ns = bpf_ktime_get_ns();
	}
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
