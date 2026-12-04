/* SPDX-License-Identifier: Dual BSD/GPL
 *
 * Shared LSM event / config layout (eBPF + userspace).
 * LSM hooks have no write buffer; entropy stays on VFS fentry.
 */

#ifndef ENTROPY_GUARD_LSM_H
#define ENTROPY_GUARD_LSM_H

#ifndef __u8
typedef unsigned char __u8;
typedef unsigned short __u16;
typedef unsigned int __u32;
typedef unsigned long long __u64;
#endif

#define LSM_COMM_LEN 16
#define LSM_NAME_LEN 32

enum lsm_op {
	LSM_OP_FILE_PERMISSION = 1,
	LSM_OP_INODE_UNLINK = 2,
	LSM_OP_INODE_RENAME = 3,
};

/* Userspace config written into the lsm_cfg array (key 0).
 * Scoped deny is the deny_tgids map (tgid -> expiry ktime, 0 = until
 * removed), not a single deny_tgid slot. deny_tgid is unused.
 */
struct lsm_cfg {
	__u32 skip_tgid;
	__u32 deny;	  /* 0 = observe-only (default). 1 = consult deny_tgids. */
	__u32 deny_tgid;  /* legacy, ignored. Blanket deny is refused. */
	__u32 log_every;  /* 0 = 1s cooldown on file_permission logs. 1 = every event. */
};

struct lsm_event {
	__u64 ktime_ns;
	__u64 inode;
	__u64 inode2; /* rename destination inode, else 0 */
	__u32 pid;
	__u32 tgid;
	__u32 uid;
	__u32 mask; /* file_permission MAY_* bits; 0 on unlink/rename */
	__u32 dev;
	__u16 op;     /* enum lsm_op */
	__u16 denied; /* 1 if the program returned -EPERM */
	char comm[LSM_COMM_LEN];
	char name[LSM_NAME_LEN];  /* rename old basename; empty otherwise */
	char name2[LSM_NAME_LEN]; /* rename new basename */
	__u64 cgroup_id;
	__u32 uid_ns;
	__u8 in_userns;
	__u8 _pad3[3];
};

#endif /* ENTROPY_GUARD_LSM_H */
