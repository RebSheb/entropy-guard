// SPDX-License-Identifier: Dual BSD/GPL
/*
 * BPF LSM attach: deny path for write / unlink / rename.
 *
 * Default is observe-only (always return 0). LSM file hooks do not receive
 * the user write buffer, so Shannon entropy stays on fentry/vfs_write in
 * entropy.bpf.c. These programs log deniable events and can return -EPERM
 * for tgids present in deny_tgids, or for a loaded policy deny rule, when
 * userspace sets deny=1. Policy deny prefers host inode identity.
 *
 * Extra observe-only hooks: file_open (and an in-kernel read-open map),
 * read-then-overwrite when that tgid later writes the same inode, and
 * mmap_file for PROT_WRITE|MAP_SHARED. New hooks never return -EPERM.
 *
 * Needs CONFIG_BPF_LSM=y and bpf on the active LSM list
 * (/sys/kernel/security/lsm; some distros need lsm=...,bpf on the cmdline).
 */

#include <linux/types.h>
#include <linux/bpf.h>

#include "lsm.h"
#include "lsm_policy.h"
#include "proc.h"
#include "scope.h"

#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>
#include <bpf/bpf_core_read.h>

char LICENSE[] SEC("license") = "Dual BSD/GPL";

typedef unsigned short umode_t;
typedef __u32 dev_t;

struct super_block___eg {
	dev_t s_dev;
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
	unsigned int f_mode;
	struct inode___eg *f_inode;
	struct path___eg f_path;
} __attribute__((preserve_access_index));

struct user_namespace___eg {
	struct user_namespace___eg *parent;
} __attribute__((preserve_access_index));

struct cred___eg {
	struct user_namespace___eg *user_ns;
} __attribute__((preserve_access_index));

struct mm_struct___eg {
	struct file___eg *exe_file;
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

struct file;
struct inode;
struct dentry;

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

#ifndef S_IFMT
#define S_IFMT 00170000
#endif
#ifndef S_IFREG
#define S_IFREG 0100000
#endif
#ifndef MAY_WRITE
#define MAY_WRITE 0x00000002
#endif
#ifndef MAY_APPEND
#define MAY_APPEND 0x00000008
#endif
#ifndef FMODE_READ
#define FMODE_READ LSM_FMODE_READ
#endif
#ifndef PROT_WRITE
#define PROT_WRITE LSM_PROT_WRITE
#endif
#ifndef MAP_SHARED
#define MAP_SHARED LSM_MAP_SHARED
#endif

#define LSM_EPERM 1
#define LSM_PERM_COOLDOWN_NS 1000000000ULL

struct {
	__uint(type, BPF_MAP_TYPE_RINGBUF);
	__uint(max_entries, 1 << 18); /* 256 KiB */
} lsm_events SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, struct lsm_cfg);
} lsm_cfg SEC(".maps");

/* Last file_permission log ktime per tgid (observe-only noise control). */
struct {
	__uint(type, BPF_MAP_TYPE_LRU_HASH);
	__uint(max_entries, 4096);
	__type(key, __u32);
	__type(value, __u64);
} lsm_perm_last SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_LRU_HASH);
	__uint(max_entries, 4096);
	__type(key, __u32);
	__type(value, __u64);
} lsm_open_last SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_LRU_HASH);
	__uint(max_entries, 4096);
	__type(key, __u32);
	__type(value, __u64);
} lsm_mmap_last SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_LRU_HASH);
	__uint(max_entries, 4096);
	__type(key, __u32);
	__type(value, __u64);
} lsm_rwo_last SEC(".maps");

struct eg_read_key {
	__u32 tgid;
	__u32 dev;
	__u64 ino;
	__u64 start_ns; /* task start_boottime; tgid reuse must not inherit a read */
};

/* tgid+start+inode opened for read. A later write of that inode is overwrite. */
struct {
	__uint(type, BPF_MAP_TYPE_LRU_HASH);
	__uint(max_entries, 8192);
	__type(key, struct eg_read_key);
	__type(value, __u64);
} read_opens SEC(".maps");

/* tgid -> expiry (bpf_ktime_get_ns). 0 means until userspace deletes it.
 * Missing key matches nobody. Several tgids can be denied at once.
 */
struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 64);
	__type(key, __u32);
	__type(value, __u64);
} deny_tgids SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, struct lsm_pol_cfg);
} lsm_pol_cfg SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, LSM_POL_RULES);
	__type(key, __u32);
	__type(value, struct lsm_pol_rule);
} lsm_pol_rules SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, LSM_POL_RULES * LSM_POL_INOS);
	__type(key, struct lsm_pol_ino_key);
	__type(value, __u8);
} lsm_pol_inos SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 4096);
	__type(key, struct lsm_pol_cg_key);
	__type(value, __u8);
} lsm_pol_cgroups SEC(".maps");

/* cgroup id -> container id, filled by userspace as containers are seen. */
struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 256);
	__type(key, __u64);
	__type(value, char[LSM_POL_CTR]);
} lsm_pol_ctr SEC(".maps");

struct lsm_pol_scratch {
	struct eg_ino_key anc[LSM_POL_ANC];
	struct eg_walk exe;
	struct eg_walk root;
	char name[EG_SCOPE_COMP_LEN + 1];
	struct dentry___eg *cur;
	__u32 nanc;
	__u32 tgid;
	__u32 uid;
	__u32 nrules;
	__u64 cgroup_id;
	__u8 hook;
	__u8 have_exe;
	__u8 walk_ok;
	__u8 deny;
	__u8 matched;
	__u8 fail_open;
	__u8 _pad[2];
};

struct {
	__uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, struct lsm_pol_scratch);
} lsm_pol_scratch SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, __u64);
} lsm_drops SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_LRU_HASH);
	__uint(max_entries, EG_PROC_MAP_ENTRIES);
	__type(key, __u32);
	__type(value, struct eg_proc_ident);
} proc_ident SEC(".maps");

static __always_inline const struct lsm_cfg *cfg_get(void)
{
	__u32 key = 0;

	return bpf_map_lookup_elem(&lsm_cfg, &key);
}

static __always_inline int is_reg(struct inode___eg *inode)
{
	umode_t mode;

	if (!inode)
		return 0;
	mode = BPF_CORE_READ(inode, i_mode);
	return (mode & S_IFMT) == S_IFREG;
}

static __always_inline int tgid_denied(const struct lsm_cfg *cfg, __u32 tgid)
{
	__u64 *exp, now;

	if (!cfg || !cfg->deny || tgid == 0)
		return 0;
	exp = bpf_map_lookup_elem(&deny_tgids, &tgid);
	if (!exp)
		return 0;
	if (*exp == 0)
		return 1;
	now = bpf_ktime_get_ns();
	if (now >= *exp) {
		bpf_map_delete_elem(&deny_tgids, &tgid);
		return 0;
	}
	return 1;
}

struct lsm_loop_ctx {
	struct lsm_pol_scratch *s;
};

static long lsm_anc_step(__u32 idx, void *ctx)
{
	struct lsm_loop_ctx *lc = ctx;
	struct lsm_pol_scratch *s = lc ? lc->s : NULL;
	struct dentry___eg *cur, *parent;
	struct inode___eg *inode;

	(void)idx;
	if (!s || !s->cur)
		return 1;
	cur = s->cur;
	inode = BPF_CORE_READ(cur, d_inode);
	if (inode && s->nanc < LSM_POL_ANC) {
		__u32 n = s->nanc;
		__u32 i;
		__u64 ino = BPF_CORE_READ(inode, i_ino);
		__u32 dev = (__u32)BPF_CORE_READ(inode, i_sb, s_dev);

		if (n < LSM_POL_ANC) {
#pragma unroll
			for (i = 0; i < LSM_POL_ANC; i++) {
				if (i != n)
					continue;
				s->anc[i].ino = ino;
				s->anc[i].dev = dev;
				s->anc[i]._pad = 0;
			}
			s->nanc = n + 1;
		}
	}
	parent = BPF_CORE_READ(cur, d_parent);
	if (!parent || parent == cur) {
		s->walk_ok = 1;
		s->cur = NULL;
		return 1;
	}
	s->cur = parent;
	return 0;
}

__attribute__((noinline)) static void lsm_fill_exe(struct lsm_pol_scratch *s)
{
	struct task_struct___eg *t;
	struct mm_struct___eg *mm;
	struct file___eg *exe;
	struct dentry___eg *cur;
	struct eg_walk *leaf;
	__u8 i;

	if (!s)
		return;
	s->have_exe = 0;
	s->exe.n = 0;
	s->exe.from_root = 0;
	s->root.n = 0;
	s->root.from_root = 0;
	t = (struct task_struct___eg *)bpf_get_current_task_btf();
	mm = t ? BPF_CORE_READ(t, mm) : NULL;
	exe = mm ? BPF_CORE_READ(mm, exe_file) : NULL;
	cur = exe ? BPF_CORE_READ(exe, f_path.dentry) : NULL;
	if (!cur)
		return;
	leaf = &s->exe;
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
		if (!name_ptr || !parent)
			break;
		nread = bpf_probe_read_kernel_str(s->name, sizeof(s->name),
						  name_ptr);
		if (nread <= 1)
			break;
		len = (__u8)(nread - 1);
		if ((len == 1 && s->name[0] == '/') || parent == cur) {
			leaf->from_root = 1;
			break;
		}
		if (len > EG_SCOPE_COMP_MAX)
			break;
		__builtin_memcpy(leaf->comp[i], s->name, EG_SCOPE_COMP_LEN);
		leaf->len[i] = len;
		leaf->n = (__u8)(i + 1);
		cur = parent;
	}
	if (!leaf->from_root && leaf->n == EG_SCOPE_DEPTH && cur) {
		struct dentry___eg *parent = BPF_CORE_READ(cur, d_parent);

		if (parent && parent == cur)
			leaf->from_root = 1;
	}
	if (!leaf->from_root || leaf->n == 0)
		return;
	s->root.n = leaf->n;
	s->root.from_root = 1;
#pragma unroll
	for (i = 0; i < EG_SCOPE_DEPTH; i++) {
		__u8 j;

#pragma unroll
		for (j = 0; j < EG_SCOPE_DEPTH; j++) {
			if ((__u8)(i + j + 1) != leaf->n)
				continue;
			__builtin_memcpy(s->root.comp[j], leaf->comp[i],
					 EG_SCOPE_COMP_LEN);
			s->root.len[j] = leaf->len[i];
		}
	}
	eg_walk_hash(&s->root);
	s->exe = s->root;
	s->have_exe = 1;
}

static __always_inline int lsm_ino_hit(const struct lsm_pol_scratch *s, __u32 rule)
{
	__u32 i;

	if (!s)
		return 0;
#pragma unroll
	for (i = 0; i < LSM_POL_ANC; i++) {
		struct lsm_pol_ino_key key = {};
		__u8 *hit;

		if (i >= s->nanc)
			continue;
		key.rule = rule;
		key.dev = s->anc[i].dev;
		key.ino = s->anc[i].ino;
		hit = bpf_map_lookup_elem(&lsm_pol_inos, &key);
		if (hit)
			return 1;
	}
	return 0;
}

static __always_inline int lsm_bin_hit(const struct lsm_pol_rule *r,
				      const struct lsm_pol_scratch *s)
{
	__u64 got = 0;

	if (!r || !s || !s->have_exe || !r->binary_eval || !r->binary_hash)
		return 0;
	if (r->binary_n == 0 || r->binary_n > EG_SCOPE_DEPTH)
		return 0;
	if (r->binary_prefix) {
		if (r->binary_n > s->exe.n)
			return 0;
	} else if (r->binary_n != s->exe.n) {
		return 0;
	}
	if (r->binary_n == 1)
		got = s->exe.prefix_hash[0];
	else if (r->binary_n == 2)
		got = s->exe.prefix_hash[1];
	else if (r->binary_n == 3)
		got = s->exe.prefix_hash[2];
	else if (r->binary_n == 4)
		got = s->exe.prefix_hash[3];
	else if (r->binary_n == 5)
		got = s->exe.prefix_hash[4];
	else if (r->binary_n == 6)
		got = s->exe.prefix_hash[5];
	else if (r->binary_n == 7)
		got = s->exe.prefix_hash[6];
	else if (r->binary_n == 8)
		got = s->exe.prefix_hash[7];
	return got != 0 && got == r->binary_hash;
}

static __always_inline int lsm_ctr_eq(const char *rule, const char *got)
{
	if (!rule || !got || !rule[0] || !got[0])
		return 0;
	return rule[0] == got[0] && __builtin_memcmp(rule, got, LSM_POL_CTR) == 0;
}

/* 1 match, 0 no match, -1 cannot evaluate (fail open for deny). */
static __always_inline int lsm_rule_eval(const struct lsm_pol_rule *r, __u32 idx,
					const struct lsm_pol_scratch *s)
{
	if (!r || !s)
		return 0;
	if (!lsm_hook_matches(r->hook, s->hook))
		return 0;
	if (r->has_uid && s->uid != r->uid)
		return 0;
	if (r->has_tgid && s->tgid != r->tgid)
		return 0;
	if (r->has_binary) {
		if (!r->binary_eval || !s->have_exe)
			return -1;
		if (!lsm_bin_hit(r, s))
			return 0;
	}
	if (r->has_cgroup) {
		struct lsm_pol_cg_key ck = {};
		__u8 *bound;

		ck.rule = idx;
		ck.cgroup_id = s->cgroup_id;
		bound = bpf_map_lookup_elem(&lsm_pol_cgroups, &ck);
		if (!bound) {
			if (r->cgroup_id && s->cgroup_id == r->cgroup_id)
				;
			else if (!r->cgroup_eval)
				return -1;
			else
				return 0;
		}
	}
	if (r->has_container) {
		char *cid = bpf_map_lookup_elem(&lsm_pol_ctr, &s->cgroup_id);

		/* Missing map: host until userspace notes the cgroup.
		 * Deny treats that as a non-match so a container: rule
		 * cannot disable a later deny for every host process.
		 * Other actions stay unevaluable (fail open the loop).
		 */
		if (!cid)
			return r->action == LSM_ACT_DENY ? 0 : -1;
		if (cid[0] == LSM_POL_HOST_CTR[0] && cid[1] == '\0')
			return 0;
		if (!lsm_ctr_eq(r->container, cid))
			return 0;
	}
	if (r->has_path) {
		/* Unbound path at load is a non-match, not a loop abort. */
		if (!r->nino)
			return 0;
		if (!lsm_ino_hit(s, idx)) {
			if (!s->walk_ok)
				return r->action == LSM_ACT_DENY ? 0 : -1;
			return 0;
		}
	}
	return 1;
}

static long lsm_rule_step(__u32 idx, void *ctx)
{
	struct lsm_loop_ctx *lc = ctx;
	struct lsm_pol_scratch *s = lc ? lc->s : NULL;
	struct lsm_pol_rule *r;
	int ev;

	if (!s || idx >= s->nrules || idx >= LSM_POL_RULES)
		return 1;
	r = bpf_map_lookup_elem(&lsm_pol_rules, &idx);
	if (!r)
		return 1;
	ev = lsm_rule_eval(r, idx, s);
	if (ev < 0) {
		if (lsm_uneval_aborts(r->action)) {
			s->fail_open = 1;
			return 1;
		}
		return 0;
	}
	if (ev == 0)
		return 0;
	s->matched = 1;
	s->deny = (r->action == LSM_ACT_DENY) ? 1 : 0;
	return 1;
}

static __always_inline int policy_denied(const struct lsm_cfg *cfg, __u32 tgid,
					__u8 hook, struct dentry___eg *d)
{
	struct lsm_pol_cfg *pcfg;
	struct lsm_pol_scratch *s;
	struct lsm_loop_ctx lc;
	__u32 zero = 0;

	if (!cfg || !cfg->deny || tgid == 0)
		return 0;
	pcfg = bpf_map_lookup_elem(&lsm_pol_cfg, &zero);
	if (!pcfg || !pcfg->armed || pcfg->nrules == 0)
		return 0;
	s = bpf_map_lookup_elem(&lsm_pol_scratch, &zero);
	if (!s)
		return 0;
	s->nanc = 0;
	s->have_exe = 0;
	s->walk_ok = 0;
	s->deny = 0;
	s->matched = 0;
	s->fail_open = 0;
	s->cur = NULL;
	s->tgid = tgid;
	s->uid = (__u32)bpf_get_current_uid_gid();
	s->cgroup_id = bpf_get_current_cgroup_id();
	s->hook = hook;
	s->nrules = pcfg->nrules;
	s->cur = d;
	lc.s = s;
	if (pcfg->check_path && d)
		bpf_loop(LSM_POL_ANC, lsm_anc_step, &lc, 0);
	if (pcfg->check_binary)
		lsm_fill_exe(s);
	bpf_loop(LSM_POL_RULES, lsm_rule_step, &lc, 0);
	if (s->fail_open)
		return 0;
	return s->deny;
}

static __always_inline int should_deny(const struct lsm_cfg *cfg, __u32 tgid,
				      __u8 hook, struct dentry___eg *d)
{
	if (tgid_denied(cfg, tgid))
		return 1;
	return policy_denied(cfg, tgid, hook, d);
}

static __always_inline void lsm_note_drop(void)
{
	__u32 key = 0;
	__u64 *p = bpf_map_lookup_elem(&lsm_drops, &key);

	if (p)
		__sync_fetch_and_add(p, 1);
}

/*
 * LSM programs must return 0 or a negative errno in [-4095, 0].
 * Keep this out-of-line: clang turns `denied ? -EPERM : 0` into `return
 * -denied`, which the verifier rejects as an unknown scalar.
 */
__attribute__((noinline))
static int lsm_ret(int denied)
{
	/* volatile keeps the branch. Clang otherwise emits `return -denied`,
	 * and the verifier rejects that scalar at an LSM exit.
	 */
	volatile int d = denied;

	if (d)
		return -LSM_EPERM;
	return 0;
}

static __always_inline void copy_dname(struct dentry___eg *d, char *dst)
{
	const unsigned char *p;

	if (!d || !dst)
		return;
	p = BPF_CORE_READ(d, d_name.name);
	if (!p)
		return;
	bpf_probe_read_kernel_str(dst, LSM_NAME_LEN, p);
}

static __always_inline void eg_lsm_proc_ensure(void)
{
	struct task_struct___eg *t;
	struct eg_proc_ident id = {};
	struct eg_proc_ident *prev;
	struct mm_struct___eg *mm;
	struct file___eg *exe;
	struct dentry___eg *dent;
	const unsigned char *name;
	struct task_struct___eg *parent;
	__u32 tgid = bpf_get_current_pid_tgid() >> 32;

	if (tgid == 0)
		return;
	prev = bpf_map_lookup_elem(&proc_ident, &tgid);
	/* Shared with the entropy object: exec/fork/exit already filled this. */
	if (prev && !prev->exited)
		return;
	t = (struct task_struct___eg *)bpf_get_current_task_btf();
	if (!t)
		return;
	/* Tombstone reuse: do not keep the previous process exe or from_exec. */
	id.tgid = tgid;
	id.uid = (__u32)bpf_get_current_uid_gid();
	parent = BPF_CORE_READ(t, real_parent);
	id.ppid = parent ? (__u32)BPF_CORE_READ(parent, tgid) : 0;
	if (bpf_core_field_exists(t->start_boottime))
		id.start_ns = BPF_CORE_READ(t, start_boottime);
	id.seen_ns = bpf_ktime_get_ns();
	id.exited = 0;
	bpf_probe_read_kernel_str(id.comm, sizeof(id.comm), t->comm);
	mm = BPF_CORE_READ(t, mm);
	exe = mm ? BPF_CORE_READ(mm, exe_file) : NULL;
	dent = exe ? BPF_CORE_READ(exe, f_path.dentry) : NULL;
	name = dent ? BPF_CORE_READ(dent, d_name.name) : NULL;
	if (name)
		bpf_probe_read_kernel_str(id.exe, sizeof(id.exe), name);
	bpf_map_update_elem(&proc_ident, &tgid, &id, BPF_ANY);
}

static __always_inline void emit_lsm(struct inode___eg *inode,
				     struct inode___eg *inode2, __u16 op,
				     __u32 mask, int denied,
				     struct dentry___eg *old_d,
				     struct dentry___eg *new_d)
{
	struct lsm_event *e;
	__u64 pid_tgid = bpf_get_current_pid_tgid();

	eg_lsm_proc_ensure();

	e = bpf_ringbuf_reserve(&lsm_events, sizeof(*e), 0);
	if (!e) {
		lsm_note_drop();
		return;
	}

	e->ktime_ns = bpf_ktime_get_ns();
	e->inode = inode ? BPF_CORE_READ(inode, i_ino) : 0;
	e->inode2 = inode2 ? BPF_CORE_READ(inode2, i_ino) : 0;
	e->pid = (__u32)pid_tgid;
	e->tgid = pid_tgid >> 32;
	e->uid = (__u32)bpf_get_current_uid_gid();
	e->mask = mask;
	e->dev = inode ? (__u32)BPF_CORE_READ(inode, i_sb, s_dev) : 0;
	e->op = op;
	e->denied = denied ? 1 : 0;
	e->name[0] = 0;
	e->name2[0] = 0;
	copy_dname(old_d, e->name);
	copy_dname(new_d, e->name2);
	bpf_get_current_comm(&e->comm, sizeof(e->comm));
	e->cgroup_id = bpf_get_current_cgroup_id();
	e->uid_ns = 0;
	e->in_userns = eg_in_userns();
	bpf_ringbuf_submit(e, 0);
}

static __always_inline int cooled_tgid(void *map, const struct lsm_cfg *cfg,
				      __u32 tgid)
{
	__u64 now, *last;

	if (cfg && cfg->log_every)
		return 0;
	now = bpf_ktime_get_ns();
	last = bpf_map_lookup_elem(map, &tgid);
	if (last && now - *last < LSM_PERM_COOLDOWN_NS)
		return 1;
	bpf_map_update_elem(map, &tgid, &now, BPF_ANY);
	return 0;
}

static __always_inline __u64 eg_task_start_ns(void)
{
	struct task_struct___eg *t = (void *)bpf_get_current_task_btf();

	if (!t || !bpf_core_field_exists(t->start_boottime))
		return 0;
	return BPF_CORE_READ(t, start_boottime);
}

static __always_inline void fill_read_key(struct eg_read_key *k,
					  struct inode___eg *inode, __u32 tgid)
{
	k->tgid = tgid;
	k->ino = inode ? BPF_CORE_READ(inode, i_ino) : 0;
	k->dev = inode ? (__u32)BPF_CORE_READ(inode, i_sb, s_dev) : 0;
	k->start_ns = eg_task_start_ns();
}

static __always_inline void note_read_open(struct inode___eg *inode, __u32 tgid)
{
	struct eg_read_key k = {};
	__u64 now;

	if (!inode || tgid == 0)
		return;
	fill_read_key(&k, inode, tgid);
	now = bpf_ktime_get_ns();
	bpf_map_update_elem(&read_opens, &k, &now, BPF_ANY);
}

/* 1 if this tgid read the inode within the TTL. Does not consume the key. */
static __always_inline int saw_read_open(struct inode___eg *inode, __u32 tgid)
{
	struct eg_read_key k = {};
	__u64 *prev, now;

	if (!inode || tgid == 0)
		return 0;
	fill_read_key(&k, inode, tgid);
	prev = bpf_map_lookup_elem(&read_opens, &k);
	if (!prev)
		return 0;
	now = bpf_ktime_get_ns();
	if (now < *prev || now - *prev > LSM_READ_OPEN_TTL_NS) {
		bpf_map_delete_elem(&read_opens, &k);
		return 0;
	}
	return 1;
}

static __always_inline void drop_read_open(struct inode___eg *inode, __u32 tgid)
{
	struct eg_read_key k = {};

	if (!inode || tgid == 0)
		return;
	fill_read_key(&k, inode, tgid);
	bpf_map_delete_elem(&read_opens, &k);
}

static __always_inline void maybe_read_overwrite(struct inode___eg *inode,
						 __u32 mask,
						 const struct lsm_cfg *cfg,
						 __u32 tgid,
						 struct dentry___eg *d)
{
	if (!saw_read_open(inode, tgid))
		return;
	if (cooled_tgid(&lsm_rwo_last, cfg, tgid))
		return;
	emit_lsm(inode, NULL, LSM_OP_READ_OVERWRITE, mask, 0, d, NULL);
	drop_read_open(inode, tgid);
}

static __always_inline void log_file_perm(struct inode___eg *inode, __u32 mask,
					  const struct lsm_cfg *cfg, __u32 tgid,
					  int denied, struct dentry___eg *d)
{
	if (cooled_tgid(&lsm_perm_last, cfg, tgid))
		return;
	emit_lsm(inode, NULL, LSM_OP_FILE_PERMISSION, mask, denied, d, NULL);
}

SEC("lsm/file_permission")
int BPF_PROG(eg_file_permission, struct file *file, int mask)
{
	const struct lsm_cfg *cfg;
	struct file___eg *f = (struct file___eg *)file;
	struct inode___eg *inode;
	__u64 pid_tgid;
	__u32 tgid;
	int denied;

	if (!f || !(mask & (MAY_WRITE | MAY_APPEND)))
		return 0;

	cfg = cfg_get();
	pid_tgid = bpf_get_current_pid_tgid();
	tgid = pid_tgid >> 32;
	if (cfg && cfg->skip_tgid && cfg->skip_tgid == tgid)
		return 0;

	inode = BPF_CORE_READ(f, f_inode);
	if (!is_reg(inode))
		return 0;

	denied = should_deny(cfg, tgid, LSM_HOOK_REWRITE,
			     BPF_CORE_READ(f, f_path.dentry));
	log_file_perm(inode, (__u32)mask, cfg, tgid, denied,
		      BPF_CORE_READ(f, f_path.dentry));
	maybe_read_overwrite(inode, (__u32)mask, cfg, tgid,
			     BPF_CORE_READ(f, f_path.dentry));
	return lsm_ret(denied);
}

SEC("lsm/file_open")
int BPF_PROG(eg_file_open, struct file *file)
{
	const struct lsm_cfg *cfg;
	struct file___eg *f = (struct file___eg *)file;
	struct inode___eg *inode;
	__u64 pid_tgid;
	__u32 tgid, mode;

	if (!f)
		return 0;

	cfg = cfg_get();
	pid_tgid = bpf_get_current_pid_tgid();
	tgid = pid_tgid >> 32;
	if (cfg && cfg->skip_tgid && cfg->skip_tgid == tgid)
		return 0;

	inode = BPF_CORE_READ(f, f_inode);
	if (!is_reg(inode))
		return 0;

	mode = 0;
	if (bpf_core_field_exists(f->f_mode))
		mode = BPF_CORE_READ(f, f_mode);
	if (mode & FMODE_READ)
		note_read_open(inode, tgid);

	if (!cooled_tgid(&lsm_open_last, cfg, tgid))
		emit_lsm(inode, NULL, LSM_OP_FILE_OPEN, mode, 0,
			 BPF_CORE_READ(f, f_path.dentry), NULL);
	return 0;
}

SEC("lsm/mmap_file")
int BPF_PROG(eg_mmap_file, struct file *file, unsigned long reqprot,
	     unsigned long prot, unsigned long flags)
{
	const struct lsm_cfg *cfg;
	struct file___eg *f = (struct file___eg *)file;
	struct inode___eg *inode;
	__u64 pid_tgid;
	__u32 tgid;

	(void)reqprot;
	if (!f)
		return 0;
	/* Hook is file, reqprot, prot, flags. MAP_PRIVATE ELF maps are not stores. */
	if (!(prot & PROT_WRITE) || !(flags & MAP_SHARED))
		return 0;

	cfg = cfg_get();
	pid_tgid = bpf_get_current_pid_tgid();
	tgid = pid_tgid >> 32;
	if (cfg && cfg->skip_tgid && cfg->skip_tgid == tgid)
		return 0;

	inode = BPF_CORE_READ(f, f_inode);
	if (!is_reg(inode))
		return 0;

	if (!cooled_tgid(&lsm_mmap_last, cfg, tgid))
		emit_lsm(inode, NULL, LSM_OP_MMAP_FILE, (__u32)prot, 0,
			 BPF_CORE_READ(f, f_path.dentry), NULL);
	maybe_read_overwrite(inode, (__u32)prot, cfg, tgid,
			     BPF_CORE_READ(f, f_path.dentry));
	return 0;
}

SEC("lsm/inode_unlink")
int BPF_PROG(eg_inode_unlink, struct inode *dir, struct dentry *dentry)
{
	const struct lsm_cfg *cfg;
	struct dentry___eg *d = (struct dentry___eg *)dentry;
	struct inode___eg *inode;
	__u64 pid_tgid;
	__u32 tgid;
	int denied;

	(void)dir;
	if (!d)
		return 0;

	cfg = cfg_get();
	pid_tgid = bpf_get_current_pid_tgid();
	tgid = pid_tgid >> 32;
	if (cfg && cfg->skip_tgid && cfg->skip_tgid == tgid)
		return 0;

	inode = BPF_CORE_READ(d, d_inode);
	if (!is_reg(inode))
		return 0;

	denied = should_deny(cfg, tgid, LSM_HOOK_UNLINK, d);
	emit_lsm(inode, NULL, LSM_OP_INODE_UNLINK, 0, denied, d, NULL);
	return lsm_ret(denied);
}

SEC("lsm/inode_rename")
int BPF_PROG(eg_inode_rename, struct inode *old_dir, struct dentry *old_dentry,
	     struct inode *new_dir, struct dentry *new_dentry)
{
	const struct lsm_cfg *cfg;
	struct dentry___eg *old_d = (struct dentry___eg *)old_dentry;
	struct dentry___eg *new_d = (struct dentry___eg *)new_dentry;
	struct inode___eg *inode, *inode2;
	__u64 pid_tgid;
	__u32 tgid;
	int denied;

	(void)old_dir;
	(void)new_dir;
	if (!old_d)
		return 0;

	cfg = cfg_get();
	pid_tgid = bpf_get_current_pid_tgid();
	tgid = pid_tgid >> 32;
	if (cfg && cfg->skip_tgid && cfg->skip_tgid == tgid)
		return 0;

	inode = BPF_CORE_READ(old_d, d_inode);
	if (!is_reg(inode))
		return 0;
	inode2 = new_d ? BPF_CORE_READ(new_d, d_inode) : NULL;

	denied = should_deny(cfg, tgid, LSM_HOOK_RENAME, old_d);
	if (!denied && new_d)
		denied = should_deny(cfg, tgid, LSM_HOOK_RENAME, new_d);
	emit_lsm(inode, inode2, LSM_OP_INODE_RENAME, 0, denied, old_d, new_d);
	return lsm_ret(denied);
}
