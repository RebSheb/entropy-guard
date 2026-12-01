// SPDX-License-Identifier: Dual BSD/GPL
/*
 * Log-only CO-RE probe: sample a 256-byte slice of each vfs_write, compute
 * Shannon entropy of that sample, emit a ring-buffer event.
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

char LICENSE[] SEC("license") = "Dual BSD/GPL";

typedef unsigned short umode_t;
typedef __u32 dev_t;
typedef __s64 loff_t;

/* Minimal CO-RE views of kernel types we actually touch. Field offsets
 * are relocated from the running kernel's BTF at load time. */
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

struct file;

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

SEC("fentry/vfs_write")
int BPF_PROG(entropy_vfs_write, struct file *file, const char *buf,
	     unsigned long count, loff_t *pos)
{
	struct file___eg *f = (struct file___eg *)file;
	struct inode___eg *inode;
	struct scratch *s;
	struct entropy_event *e;
	__u32 key = 0;
	__u32 *skip;
	__u64 pid_tgid;
	__u32 tgid;
	__u32 n;
	umode_t mode;

	(void)pos;

	if (!f || !buf || count == 0)
		return 0;

	pid_tgid = bpf_get_current_pid_tgid();
	tgid = pid_tgid >> 32;
	skip = bpf_map_lookup_elem(&skip_tgid, &key);
	if (skip && *skip != 0 && *skip == tgid)
		return 0;
	{
		char comm[ENTROPY_COMM_LEN];

		bpf_get_current_comm(&comm, sizeof(comm));
		if (bpf_strncmp(comm, ENTROPY_COMM_LEN, "entropy-guard") == 0)
			return 0;
	}

	inode = BPF_CORE_READ(f, f_inode);
	if (!inode)
		return 0;
	mode = BPF_CORE_READ(inode, i_mode);
	if ((mode & S_IFMT) != S_IFREG)
		return 0;

	s = bpf_map_lookup_elem(&scratch_map, &key);
	if (!s)
		return 0;

	n = count > ENTROPY_SAMPLE_SIZE ? ENTROPY_SAMPLE_SIZE : (__u32)count;
	if (n == 0 || n > ENTROPY_SAMPLE_SIZE)
		return 0;

	shannon_hist_clear(s->count);
	if (bpf_probe_read_user(s->sample, n, buf))
		return 0;
	shannon_hist_add(s->count, s->sample, n);

	e = bpf_ringbuf_reserve(&events, sizeof(*e), 0);
	if (!e)
		return 0;

	e->ktime_ns = bpf_ktime_get_ns();
	e->inode = BPF_CORE_READ(inode, i_ino);
	e->pid = (__u32)pid_tgid;
	e->tgid = tgid;
	e->uid = (__u32)bpf_get_current_uid_gid();
	e->write_len = count > 0xffffffffUL ? 0xffffffffU : (__u32)count;
	e->dev = (__u32)BPF_CORE_READ(inode, i_sb, s_dev);
	e->sample_len = (__u16)n;
	e->entropy_mbit = shannon_mbit(s->count, n);
	bpf_get_current_comm(&e->comm, sizeof(e->comm));

	bpf_ringbuf_submit(e, 0);
	return 0;
}
