/* SPDX-License-Identifier: Dual BSD/GPL
 *
 * Shared ring-buffer event layout (eBPF + userspace).
 * Keep this header free of kernel-only types so both sides can include it.
 *
 * One ring-buffer record per tgid window (not per write). Sampling still
 * happens on each vfs_write; only the window summary is exported.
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
#define ENTROPY_MAX_MBIT 8000 /* 8.000 bits/byte */
#define ENTROPY_DEFAULT_WINDOW_NS 1000000000ULL /* 1s */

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
	__u16 entropy_mean_mbit; /* mean of per-write sample millibits */
	__u8 unique_capped; /* 1 if unique-inode map was full */
	__u8 _pad[7];
	char comm[ENTROPY_COMM_LEN];
};

#endif /* ENTROPY_GUARD_ENTROPY_H */
