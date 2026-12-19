/* SPDX-License-Identifier: Dual BSD/GPL
 *
 * Process identity recorded at exec/fork/exit. Shared by the probe and
 * userspace. Keep this header free of kernel-only types.
 *
 * Copyright (c) 2026. All rights reserved. Personal project; not open source.
 */

#ifndef ENTROPY_GUARD_PROC_H
#define ENTROPY_GUARD_PROC_H

#ifndef __u8
typedef unsigned char __u8;
typedef unsigned short __u16;
typedef unsigned int __u32;
typedef unsigned long long __u64;
#endif

#define EG_PROC_COMM_LEN 16
#define EG_PROC_EXE_LEN 128
#define EG_PROC_MAP_ENTRIES 4096

/* One slot per tgid. Filled on fork/exec, marked exited on leader exit.
 * Tombstones stay until LRU eviction so a late canary or LSM event can
 * still name the binary and parent after /proc is gone.
 */
struct eg_proc_ident {
	__u32 tgid;
	__u32 ppid;
	__u32 uid;
	__u32 _pad;
	__u64 start_ns; /* task start_boottime when the field exists */
	__u64 seen_ns;	/* last cache update (bpf_ktime_get_ns) */
	__u8 exited;
	__u8 from_exec; /* 1 if exe was taken from an exec */
	__u8 _pad2[6];
	char comm[EG_PROC_COMM_LEN];
	char exe[EG_PROC_EXE_LEN];
};

#endif /* ENTROPY_GUARD_PROC_H */
