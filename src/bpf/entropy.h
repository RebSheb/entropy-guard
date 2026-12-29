/* SPDX-License-Identifier: Dual MIT/GPL
 *
 * Shared ring-buffer event layout (eBPF + userspace).
 * Keep this header free of kernel-only types so both sides can include it.
 *
 * One ring-buffer record per tgid window (not per write). Bytes/writes
 * count every vfs_write; Shannon runs on a configurable subset.
 */

#ifndef ENTROPY_GUARD_ENTROPY_H
#define ENTROPY_GUARD_ENTROPY_H

#ifndef __u8
typedef unsigned char __u8;
typedef unsigned short __u16;
typedef unsigned int __u32;
typedef unsigned long long __u64;
#endif

#define ENTROPY_COMM_LEN 16
#define ENTROPY_SAMPLE_SIZE 256
#define ENTROPY_MAX_MBIT 8000 /* 8.000 bits/byte; only if all 256 values appear */
#define ENTROPY_HIGH_MBIT 7000 /* default high-entropy window; not 7.5 */
#define ENTROPY_DEFAULT_WINDOW_NS 1000000000ULL /* 1s */

#define ENTROPY_DEFAULT_FIRST_K 2
#define ENTROPY_DEFAULT_INODE_CAP 32
#define ENTROPY_DEFAULT_EVERY_N 16
#define ENTROPY_DEFAULT_ESCALATE_MBIT 6000 /* 6.000 bits/byte */

/* Tunable Shannon policy. Userspace writes this into sample_cfg. */
struct entropy_sample_cfg {
	__u32 first_k; /* Shannon first K writes in the window; 0 = off */
	__u32 inode_cap; /* Shannon first write to a new inode, up to this many; 0 = off */
	__u32 every_n; /* Shannon every Nth write; 0 = off, 1 = every write */
	__u16 escalate_mbit; /* every-write Shannon after a sample >= this; 0 = never */
	__u8 sample_all; /* 1 = Shannon every write (detect profile) */
	__u8 _pad;
};

struct entropy_event {
	__u64 ktime_ns; /* window start (bpf_ktime_get_ns) */
	__u64 window_ns; /* configured window length */
	__u64 bytes; /* sum of vfs_write counts in the window */
	__u32 writes;
	__u32 unique_inodes;
	__u32 pid; /* last tid seen in the window */
	__u32 tgid;
	__u32 uid;
	__u16 entropy_max_mbit;
	__u16 entropy_mean_mbit; /* mean of Shannon-scored samples only */
	__u8 unique_capped; /* 1 if unique-inode map was full */
	__u8 escalated; /* 1 if this tgid crossed escalate_mbit */
	__u16 _pad;
	__u32 samples; /* Shannon-scored writes in the window */
	__u64 magic_ino; /* inode of the last magic flip in this window */
	__u32 magic_flips; /* recognised type changed on a header sample */
	__u8 magic_from;
	__u8 magic_to;
	__u8 nofreeze; /* score, but userspace must not freeze this tgid */
	__u8 _pad2;
	char comm[ENTROPY_COMM_LEN];
	__u64 cgroup_id; /* bpf_get_current_cgroup_id, 0 if unknown */
	__u32 uid_ns; /* 0 in BPF; userspace fills it from /proc/<tgid>/uid_map */
	__u8 in_userns; /* 1 if cred->user_ns is not the init user namespace */
	__u8 _pad3[3];
	__u64 last_ino; /* inode of the last vfs_write in this window */
	__u32 last_dev; /* kernel dev of last_ino */
	__u32 _pad4;
};

#endif /* ENTROPY_GUARD_ENTROPY_H */
