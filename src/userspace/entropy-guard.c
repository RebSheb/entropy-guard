// SPDX-License-Identifier: Dual BSD/GPL
/*
 * Userspace reader for the log-only entropy-guard probe.
 * Loads the embedded CO-RE object, attaches fentry/vfs_write, logs events.
 */

#include <errno.h>
#include <getopt.h>
#include <signal.h>
#include <stdarg.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/resource.h>
#include <unistd.h>

#include <bpf/libbpf.h>
#include <bpf/bpf.h>

#include "entropy.h"

extern const unsigned char entropy_bpf_o[];
extern const unsigned int entropy_bpf_o_len;

static volatile sig_atomic_t exiting;

static FILE *jsonl_fp;
static bool text_out = true;
static __u32 self_tgid;
static unsigned long max_events;
static unsigned long event_count;

static void on_signal(int sig)
{
	(void)sig;
	exiting = 1;
}

static int libbpf_print(enum libbpf_print_level level, const char *fmt, va_list args)
{
	if (level > LIBBPF_WARN)
		return 0;
	return vfprintf(stderr, fmt, args);
}

static unsigned dev_major(uint32_t dev)
{
	return (dev & 0xfff00) >> 8;
}

static unsigned dev_minor(uint32_t dev)
{
	return (dev & 0xff) | ((dev >> 12) & 0xfff00);
}

static void json_escape(const char *in, char *out, size_t out_sz)
{
	size_t o = 0;

	for (; *in && o + 2 < out_sz; in++) {
		unsigned char c = (unsigned char)*in;

		if (c == '\\' || c == '"') {
			if (o + 3 >= out_sz)
				break;
			out[o++] = '\\';
			out[o++] = (char)c;
		} else if (c >= 0x20 && c != 0x7f) {
			out[o++] = (char)c;
		}
	}
	out[o] = '\0';
}

static int handle_event(void *ctx, void *data, size_t data_sz)
{
	const struct entropy_event *e = data;
	char comm[ENTROPY_COMM_LEN * 2];
	unsigned maj, min;

	(void)ctx;
	if (data_sz < sizeof(*e))
		return 0;

	/* Break a feedback loop if JSONL/text is itself a regular file. */
	if (e->tgid == self_tgid)
		return 0;
	if (strncmp(e->comm, "entropy-guard", ENTROPY_COMM_LEN) == 0)
		return 0;

	if (max_events && event_count >= max_events) {
		exiting = 1;
		return 0;
	}
	event_count++;

	maj = dev_major(e->dev);
	min = dev_minor(e->dev);
	json_escape(e->comm, comm, sizeof(comm));

	if (text_out) {
		printf("ktime_ns=%llu pid=%u tgid=%u uid=%u comm=%s write_len=%u sample_len=%u entropy=%u.%03u inode=%llu dev=%u:%u\n",
		       (unsigned long long)e->ktime_ns, e->pid, e->tgid, e->uid,
		       comm[0] ? comm : e->comm, e->write_len, e->sample_len,
		       e->entropy_mbit / 1000, e->entropy_mbit % 1000,
		       (unsigned long long)e->inode, maj, min);
		fflush(stdout);
	}

	if (jsonl_fp) {
		fprintf(jsonl_fp,
			"{\"ktime_ns\":%llu,\"pid\":%u,\"tgid\":%u,\"uid\":%u,\"comm\":\"%s\",\"write_len\":%u,\"sample_len\":%u,\"entropy\":%u.%03u,\"inode\":%llu,\"dev\":\"%u:%u\"}\n",
			(unsigned long long)e->ktime_ns, e->pid, e->tgid, e->uid,
			comm, e->write_len, e->sample_len, e->entropy_mbit / 1000,
			e->entropy_mbit % 1000, (unsigned long long)e->inode, maj,
			min);
		fflush(jsonl_fp);
	}

	return 0;
}

static void usage(const char *argv0)
{
	fprintf(stderr,
		"Usage: %s [options]\n"
		"  Log-only write-entropy probe. No blocking, freeze, or snapshots.\n\n"
		"  -j, --jsonl PATH   Write JSONL events to PATH ('-' = JSONL on stdout)\n"
		"  -n, --max-events N Stop after N logged events (0 = unlimited)\n"
		"  -q, --quiet        Do not print text lines to stdout\n"
		"  -h, --help         Show this help\n",
		argv0);
}

int main(int argc, char **argv)
{
	static const struct option long_opts[] = {
		{ "jsonl", required_argument, NULL, 'j' },
		{ "max-events", required_argument, NULL, 'n' },
		{ "quiet", no_argument, NULL, 'q' },
		{ "help", no_argument, NULL, 'h' },
		{ NULL, 0, NULL, 0 },
	};
	struct bpf_object *obj = NULL;
	struct bpf_program *prog;
	struct bpf_link *link = NULL;
	struct bpf_map *events_map, *skip_map;
	struct ring_buffer *rb = NULL;
	struct rlimit rlim = {
		.rlim_cur = RLIM_INFINITY,
		.rlim_max = RLIM_INFINITY,
	};
	const char *jsonl_path = NULL;
	__u32 key = 0;
	__u32 self_tgid;
	int err = 0;
	int opt;

	while ((opt = getopt_long(argc, argv, "j:n:qh", long_opts, NULL)) != -1) {
		switch (opt) {
		case 'j':
			jsonl_path = optarg;
			break;
		case 'n':
			max_events = strtoul(optarg, NULL, 10);
			break;
		case 'q':
			text_out = false;
			break;
		case 'h':
			usage(argv[0]);
			return 0;
		default:
			usage(argv[0]);
			return 1;
		}
	}

	if (jsonl_path) {
		if (strcmp(jsonl_path, "-") == 0) {
			jsonl_fp = stdout;
			text_out = false;
		} else {
			jsonl_fp = fopen(jsonl_path, "a");
			if (!jsonl_fp) {
				fprintf(stderr, "fopen %s: %s\n", jsonl_path,
					strerror(errno));
				return 1;
			}
		}
	}

	libbpf_set_print(libbpf_print);
	(void)setrlimit(RLIMIT_MEMLOCK, &rlim);

	obj = bpf_object__open_mem(entropy_bpf_o, entropy_bpf_o_len, NULL);
	if (!obj) {
		err = -errno;
		fprintf(stderr, "failed to open BPF object: %s\n", strerror(-err));
		goto out;
	}

	err = bpf_object__load(obj);
	if (err) {
		fprintf(stderr,
			"failed to load BPF object (%d): %s\n"
			"Need CONFIG_DEBUG_INFO_BTF=y (/sys/kernel/btf/vmlinux) and privileges\n"
			"(root, or CAP_BPF + CAP_PERFMON + CAP_SYS_ADMIN).\n",
			err, strerror(-err));
		goto out;
	}

	self_tgid = (__u32)getpid();
	skip_map = bpf_object__find_map_by_name(obj, "skip_tgid");
	if (!skip_map) {
		fprintf(stderr, "skip_tgid map missing\n");
		err = -ENOENT;
		goto out;
	}
	err = bpf_map__update_elem(skip_map, &key, sizeof(key), &self_tgid,
				   sizeof(self_tgid), BPF_ANY);
	if (err) {
		fprintf(stderr, "failed to set skip_tgid: %s\n", strerror(-err));
		goto out;
	}
	{
		__u32 got = 0;

		err = bpf_map__lookup_elem(skip_map, &key, sizeof(key), &got,
					   sizeof(got), 0);
		if (err || got != self_tgid) {
			fprintf(stderr,
				"skip_tgid readback failed (err=%d got=%u expected=%u)\n",
				err, got, self_tgid);
			err = err ? err : -EIO;
			goto out;
		}
	}

	prog = bpf_object__find_program_by_name(obj, "entropy_vfs_write");
	if (!prog) {
		fprintf(stderr, "program entropy_vfs_write missing\n");
		err = -ENOENT;
		goto out;
	}

	link = bpf_program__attach(prog);
	if (!link) {
		err = -errno;
		fprintf(stderr,
			"failed to attach fentry/vfs_write: %s\n"
			"vfs_write must be a BTF-exported kernel function (typical on 5.8+ with BTF).\n",
			strerror(-err));
		goto out;
	}

	events_map = bpf_object__find_map_by_name(obj, "events");
	if (!events_map) {
		fprintf(stderr, "events map missing\n");
		err = -ENOENT;
		goto out;
	}

	rb = ring_buffer__new(bpf_map__fd(events_map), handle_event, NULL, NULL);
	if (!rb) {
		err = -errno;
		fprintf(stderr, "failed to create ring buffer: %s\n",
			strerror(-err));
		goto out;
	}

	signal(SIGINT, on_signal);
	signal(SIGTERM, on_signal);

	fprintf(stderr,
		"entropy-guard: log-only, sampling %d bytes of each vfs_write (skip tgid=%u). Ctrl-C to stop.\n",
		ENTROPY_SAMPLE_SIZE, self_tgid);

	while (!exiting) {
		err = ring_buffer__poll(rb, 100);
		if (err == -EINTR) {
			err = 0;
			break;
		}
		if (err < 0) {
			fprintf(stderr, "ring_buffer__poll: %s\n", strerror(-err));
			break;
		}
		err = 0;
	}

out:
	ring_buffer__free(rb);
	bpf_link__destroy(link);
	bpf_object__close(obj);
	if (jsonl_fp && jsonl_fp != stdout)
		fclose(jsonl_fp);
	return err ? 1 : 0;
}
