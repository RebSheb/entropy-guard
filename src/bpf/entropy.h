/* SPDX-License-Identifier: Dual BSD/GPL
 *
 * Shared ring-buffer event layout (eBPF + userspace).
 * Keep this header free of kernel-only types so both sides can include it.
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

struct entropy_event {
	__u64 ktime_ns;
	__u64 inode;
	__u32 pid;
	__u32 tgid;
	__u32 uid;
	__u32 write_len;
	__u32 dev;
	__u16 sample_len;
	__u16 entropy_mbit; /* millibits/byte of the sample, 0–8000 */
	char comm[ENTROPY_COMM_LEN];
};

#endif /* ENTROPY_GUARD_ENTROPY_H */
