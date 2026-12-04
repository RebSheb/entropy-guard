// SPDX-License-Identifier: Dual BSD/GPL
/*
 * BPF LSM attach: future deny path for write / unlink / rename.
 *
 * Default is observe-only (always return 0). LSM file hooks do not receive
 * the user write buffer, so Shannon entropy stays on fentry/vfs_write in
 * entropy.bpf.c. These programs log deniable events and can return -EPERM
 * later for tgids present in deny_tgids when userspace sets deny=1.
 *
 * Needs CONFIG_BPF_LSM=y and bpf on the active LSM list
 * (/sys/kernel/security/lsm; some distros need lsm=...,bpf on the cmdline).
 */

#include <linux/types.h>
#include <linux/bpf.h>

#include "lsm.h"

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

struct file___eg {
	struct inode___eg *f_inode;
} __attribute__((preserve_access_index));

struct qstr___eg {
	const unsigned char *name;
} __attribute__((preserve_access_index));

struct dentry___eg {
	struct inode___eg *d_inode;
	struct qstr___eg d_name;
} __attribute__((preserve_access_index));

struct user_namespace___eg {
	struct user_namespace___eg *parent;
} __attribute__((preserve_access_index));

struct cred___eg {
	struct user_namespace___eg *user_ns;
} __attribute__((preserve_access_index));

struct task_struct___eg {
	struct cred___eg *real_cred;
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
	__type(value, __u64);
} lsm_drops SEC(".maps");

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

static __always_inline int should_deny(const struct lsm_cfg *cfg, __u32 tgid)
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

static __always_inline void emit_lsm(struct inode___eg *inode,
				     struct inode___eg *inode2, __u16 op,
				     __u32 mask, int denied,
				     struct dentry___eg *old_d,
				     struct dentry___eg *new_d)
{
	struct lsm_event *e;
	__u64 pid_tgid = bpf_get_current_pid_tgid();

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

static __always_inline void log_file_perm(struct inode___eg *inode, __u32 mask,
					  const struct lsm_cfg *cfg, __u32 tgid,
					  int denied)
{
	__u64 now, *last;

	if (cfg && !cfg->log_every) {
		now = bpf_ktime_get_ns();
		last = bpf_map_lookup_elem(&lsm_perm_last, &tgid);
		if (last && now - *last < LSM_PERM_COOLDOWN_NS)
			return;
		bpf_map_update_elem(&lsm_perm_last, &tgid, &now, BPF_ANY);
	}
	emit_lsm(inode, NULL, LSM_OP_FILE_PERMISSION, mask, denied, NULL, NULL);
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

	denied = should_deny(cfg, tgid);
	log_file_perm(inode, (__u32)mask, cfg, tgid, denied);
	return lsm_ret(denied);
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

	denied = should_deny(cfg, tgid);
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

	denied = should_deny(cfg, tgid);
	emit_lsm(inode, inode2, LSM_OP_INODE_RENAME, 0, denied, old_d, new_d);
	return lsm_ret(denied);
}
