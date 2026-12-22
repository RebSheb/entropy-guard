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
	LSM_OP_FILE_OPEN = 4,
	LSM_OP_READ_OVERWRITE = 5,
	LSM_OP_MMAP_FILE = 6,
};

/* file_open records a read; a later write of the same inode by the same
 * tgid and start_boottime within this TTL is read-then-overwrite.
 * mmap_file uses the same map. tgid reuse must not inherit the old read.
 */
#define LSM_READ_OPEN_TTL_NS 60000000000ULL
#define LSM_FMODE_READ 0x1u
#define LSM_PROT_WRITE 0x2u
#define LSM_MAP_SHARED 0x01u

/* Userspace config written into the lsm_cfg array (key 0).
 * Scoped deny is the deny_tgids map (tgid -> expiry ktime, 0 = until
 * removed), not a single deny_tgid slot. deny_tgid is unused.
 */
struct lsm_cfg {
	__u32 skip_tgid;
	__u32 deny;	  /* 0 = observe-only (default). 1 = consult deny_tgids and policy. */
	__u32 deny_tgid;  /* legacy, ignored. Blanket deny is refused. */
	__u32 log_every;  /* 0 = 1s cooldown on file_permission/open/mmap logs. 1 = every event. */
};

struct lsm_event {
	__u64 ktime_ns;
	__u64 inode;
	__u64 inode2; /* rename destination inode, else 0 */
	__u32 pid;
	__u32 tgid;
	__u32 uid;
	__u32 mask; /* file_permission MAY_* bits; f_mode on open; prot on mmap */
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
