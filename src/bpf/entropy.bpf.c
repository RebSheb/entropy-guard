// SPDX-License-Identifier: Dual BSD/GPL
/*
 * Log-only CO-RE probe: sample 256 bytes of each vfs_write, score Shannon
 * entropy in-kernel, and emit one ring-buffer event per tgid window.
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
typedef __s64 loff_t;

#ifndef CLOCK_MONOTONIC
#define CLOCK_MONOTONIC 1
#endif

/* Minimal CO-RE views of kernel types we actually touch. Field offsets
 * are relocated from the running kernel's BTF at load time. */
struct inode___eg {
	umode_t i_mode;
	unsigned long i_ino;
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

struct tgid_window {
	struct bpf_timer timer;
	__u64 start_ns;
	__u64 bytes;
	__u64 entropy_sum_mbit;
	__u32 writes;
	__u32 unique_inodes;
	__u32 pid;
	__u32 uid;
	__u32 tgid;
	__u32 gen;
	__u16 entropy_max_mbit;
	__u8 unique_capped;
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

static __always_inline void emit_window(struct tgid_window *w)
{
	struct entropy_event *e;
	__u32 i;

	if (!w || w->writes == 0)
		return;

	e = bpf_ringbuf_reserve(&events, sizeof(*e), 0);
	if (!e)
		return;

	e->ktime_ns = w->start_ns;
	e->window_ns = get_window_ns();
	e->bytes = w->bytes;
	e->writes = w->writes;
	e->unique_inodes = w->unique_inodes;
	e->pid = w->pid;
	e->tgid = w->tgid;
	e->uid = w->uid;
	e->entropy_max_mbit = w->entropy_max_mbit;
	e->entropy_mean_mbit = (__u16)(w->entropy_sum_mbit / w->writes);
	e->unique_capped = w->unique_capped;
	e->_pad[0] = 0;
	e->_pad[1] = 0;
	e->_pad[2] = 0;
	e->_pad[3] = 0;
	e->_pad[4] = 0;
	e->_pad[5] = 0;
	e->_pad[6] = 0;
	bpf_for(i, 0, ENTROPY_COMM_LEN)
		e->comm[i] = w->comm[i];

	bpf_ringbuf_submit(e, 0);
}

static __always_inline void window_reset(struct tgid_window *w, __u64 now)
{
	w->start_ns = now;
	w->bytes = 0;
	w->entropy_sum_mbit = 0;
	w->writes = 0;
	w->unique_inodes = 0;
	w->entropy_max_mbit = 0;
	w->unique_capped = 0;
	w->gen++;
	if (w->gen == 0)
		w->gen = 1;
}

static int on_window_timer(void *map, int *key, struct tgid_window *w)
{
	if (w)
		emit_window(w);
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

static __always_inline void note_inode(struct tgid_window *w, __u64 ino)
{
	struct seen_key k = {};
	__u8 one = 1;
	__u8 *found;

	k.tgid = w->tgid;
	k.gen = w->gen;
	k.ino = ino;
	found = bpf_map_lookup_elem(&seen_inodes, &k);
	if (found)
		return;
	if (bpf_map_update_elem(&seen_inodes, &k, &one, BPF_NOEXIST) == 0)
		w->unique_inodes++;
	else
		w->unique_capped = 1;
}

static __always_inline void accumulate(struct tgid_window *w, __u32 pid,
				       __u32 uid, __u32 write_len, __u16 mbit,
				       __u64 ino)
{
	w->pid = pid;
	w->uid = uid;
	w->bytes += write_len;
	w->writes++;
	w->entropy_sum_mbit += mbit;
	if (mbit > w->entropy_max_mbit)
		w->entropy_max_mbit = mbit;
	note_inode(w, ino);
	bpf_get_current_comm(&w->comm, sizeof(w->comm));
}

SEC("fentry/vfs_write")
int BPF_PROG(entropy_vfs_write, struct file *file, const char *buf,
	     unsigned long count, loff_t *pos)
{
	struct file___eg *f = (struct file___eg *)file;
	struct inode___eg *inode;
	struct scratch *s;
	struct tgid_window *w;
	__u32 key = 0;
	__u32 *skip;
	__u64 pid_tgid;
	__u64 now;
	__u64 wns;
	__u64 ino;
	__u32 tgid;
	__u32 n;
	__u32 write_len;
	__u16 mbit;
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

	mbit = shannon_mbit(s->count, n);
	write_len = count > 0xffffffffUL ? 0xffffffffU : (__u32)count;
	ino = BPF_CORE_READ(inode, i_ino);
	now = bpf_ktime_get_ns();
	wns = get_window_ns();

	w = window_get(tgid, now);
	if (!w)
		return 0;

	if (w->writes && now > w->start_ns && now - w->start_ns >= wns) {
		emit_window(w);
		window_reset(w, now);
		arm_timer(w);
	}

	accumulate(w, (__u32)pid_tgid, (__u32)bpf_get_current_uid_gid(),
		   write_len, mbit, ino);
	return 0;
}

/* Flush the last window when the thread-group leader exits so short-lived
 * writers (dd, tests) do not wait for the timer. */
SEC("tp_btf/sched_process_exit")
int BPF_PROG(entropy_task_exit, void *p)
{
	struct tgid_window *w;
	__u64 pid_tgid = bpf_get_current_pid_tgid();
	__u32 pid = (__u32)pid_tgid;
	__u32 tgid = pid_tgid >> 32;

	(void)p;
	if (pid != tgid)
		return 0;
	w = bpf_map_lookup_elem(&windows, &tgid);
	if (!w)
		return 0;
	emit_window(w);
	bpf_map_delete_elem(&windows, &tgid);
	return 0;
}
