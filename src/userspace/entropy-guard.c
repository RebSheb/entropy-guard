/*
 * Userspace reader for the log-only entropy-guard probe.
 * Loads the embedded CO-RE object, attaches fentry/vfs_write, logs windows.
 * BPF LSM is a separate object: observe-only unless --lsm-deny.
 *
 * Copyright (c) 2026. All rights reserved. Personal project; not open source.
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
#include <sys/stat.h>
#include <unistd.h>

#include <bpf/libbpf.h>
#include <bpf/bpf.h>
#include <systemd/sd-journal.h>

#include "entropy.h"
#include "lsm-attach.h"

#define DEFAULT_LOG_DIR "/var/log/entropy-guard"
#define MAX_BPF_LINKS 8

extern const unsigned char entropy_bpf_o[];
extern const unsigned int entropy_bpf_o_len;

static volatile sig_atomic_t exiting;

static FILE *jsonl_fp;
static FILE *text_fp;
static bool text_out = true;
static bool journal_out = true;
static __u32 self_tgid;
static unsigned long max_events;
static unsigned long event_count;

enum {
	OPT_NO_JOURNAL = 1,
	OPT_NO_LSM = 1000,
	OPT_LSM_DENY,
	OPT_LSM_DENY_TGID,
	OPT_LSM_EVERY,
};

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

static int ensure_log_dir(const char *dir)
{
	struct stat st;

	if (stat(dir, &st) == 0) {
		if (S_ISDIR(st.st_mode))
			return 0;
		errno = ENOTDIR;
		return -1;
	}
	if (mkdir(dir, 0750) && errno != EEXIST)
		return -1;
	return 0;
}

static int handle_event(void *ctx, void *data, size_t data_sz)
{
	const struct entropy_event *e = data;
	char comm[ENTROPY_COMM_LEN * 2];
	char text[512];
	char json[640];
	const char *comm_out;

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

	json_escape(e->comm, comm, sizeof(comm));
	comm_out = comm[0] ? comm : e->comm;

	snprintf(text, sizeof(text),
		 "ktime_ns=%llu window_ns=%llu pid=%u tgid=%u uid=%u comm=%s bytes=%llu writes=%u unique_inodes=%u unique_capped=%u entropy_max=%u.%03u entropy_mean=%u.%03u",
		 (unsigned long long)e->ktime_ns,
		 (unsigned long long)e->window_ns, e->pid, e->tgid, e->uid,
		 comm_out, (unsigned long long)e->bytes, e->writes,
		 e->unique_inodes, e->unique_capped,
		 e->entropy_max_mbit / 1000, e->entropy_max_mbit % 1000,
		 e->entropy_mean_mbit / 1000, e->entropy_mean_mbit % 1000);

	snprintf(json, sizeof(json),
		 "{\"ktime_ns\":%llu,\"window_ns\":%llu,\"pid\":%u,\"tgid\":%u,\"uid\":%u,\"comm\":\"%s\",\"bytes\":%llu,\"writes\":%u,\"unique_inodes\":%u,\"unique_capped\":%s,\"entropy_max\":%u.%03u,\"entropy_mean\":%u.%03u}",
		 (unsigned long long)e->ktime_ns,
		 (unsigned long long)e->window_ns, e->pid, e->tgid, e->uid,
		 comm, (unsigned long long)e->bytes, e->writes, e->unique_inodes,
		 e->unique_capped ? "true" : "false",
		 e->entropy_max_mbit / 1000, e->entropy_max_mbit % 1000,
		 e->entropy_mean_mbit / 1000, e->entropy_mean_mbit % 1000);

	if (text_out) {
		fputs(text, stdout);
		fputc('\n', stdout);
		fflush(stdout);
	}
	if (text_fp) {
		fputs(text, text_fp);
		fputc('\n', text_fp);
		fflush(text_fp);
	}
	if (jsonl_fp) {
		fputs(json, jsonl_fp);
		fputc('\n', jsonl_fp);
		fflush(jsonl_fp);
	}
	if (journal_out) {
		sd_journal_send("MESSAGE=%s", text, "PRIORITY=6",
				"SYSLOG_IDENTIFIER=entropy-guard",
				"EG_TGID=%u", e->tgid, "EG_PID=%u", e->pid,
				"EG_UID=%u", e->uid, "EG_COMM=%s", comm_out,
				"EG_BYTES=%llu", (unsigned long long)e->bytes,
				"EG_WRITES=%u", e->writes, "EG_UNIQUE_INODES=%u",
				e->unique_inodes, "EG_ENTROPY_MAX_MBIT=%u",
				e->entropy_max_mbit, "EG_ENTROPY_MEAN_MBIT=%u",
				e->entropy_mean_mbit, NULL);
	}

	return 0;
}

static void usage(const char *argv0)
{
	fprintf(stderr,
		"Usage: %s [options]\n"
		"  Log-only write-entropy probe. LSM is observe-only unless --lsm-deny.\n\n"
		"  -j, --jsonl PATH         JSONL path ('-' = JSONL on stdout). Default: <log-dir>/events.jsonl\n"
		"  -d, --log-dir PATH       File logs directory (default %s)\n"
		"  -F, --no-file            Do not write under --log-dir\n"
		"      --no-journal         Do not send to journald\n"
		"  -w, --window-ms N        Per-tgid window length in milliseconds (default 1000)\n"
		"  -n, --max-events N       Stop after N logged windows (0 = unlimited; LSM not counted)\n"
		"  -q, --quiet              Do not print text lines to stdout\n"
		"      --no-lsm             Do not attach BPF LSM (vfs_write entropy only)\n"
		"      --lsm-every          Log every file_permission MAY_WRITE (default: 1s/tgid)\n"
		"      --lsm-deny           Return -EPERM (off by default; requires --lsm-deny-tgid)\n"
		"      --lsm-deny-tgid PID  Kernel tgid to deny (from logs; blanket deny refused)\n"
		"  -h, --help               Show this help\n",
		argv0, DEFAULT_LOG_DIR);
}

int main(int argc, char **argv)
{
	static const struct option long_opts[] = {
		{ "jsonl", required_argument, NULL, 'j' },
		{ "log-dir", required_argument, NULL, 'd' },
		{ "no-file", no_argument, NULL, 'F' },
		{ "no-journal", no_argument, NULL, OPT_NO_JOURNAL },
		{ "window-ms", required_argument, NULL, 'w' },
		{ "max-events", required_argument, NULL, 'n' },
		{ "quiet", no_argument, NULL, 'q' },
		{ "no-lsm", no_argument, NULL, OPT_NO_LSM },
		{ "lsm-deny", no_argument, NULL, OPT_LSM_DENY },
		{ "lsm-deny-tgid", required_argument, NULL, OPT_LSM_DENY_TGID },
		{ "lsm-every", no_argument, NULL, OPT_LSM_EVERY },
		{ "help", no_argument, NULL, 'h' },
		{ NULL, 0, NULL, 0 },
	};
	struct bpf_object *obj = NULL;
	struct bpf_program *prog;
	struct bpf_link *links[MAX_BPF_LINKS];
	int nlinks = 0;
	struct bpf_map *events_map, *skip_map, *window_map;
	struct ring_buffer *rb = NULL;
	struct lsm_state lsm;
	struct lsm_opts lsm_opts = {
		.enable = true,
	};
	struct rlimit rlim = {
		.rlim_cur = RLIM_INFINITY,
		.rlim_max = RLIM_INFINITY,
	};
	const char *jsonl_path = NULL;
	const char *log_dir = DEFAULT_LOG_DIR;
	bool file_out = true;
	unsigned long window_ms = 1000;
	__u32 key = 0;
	__u64 window_ns;
	char path[512];
	int err = 0;
	int opt;
	int i;

	memset(links, 0, sizeof(links));
	memset(&lsm, 0, sizeof(lsm));

	while ((opt = getopt_long(argc, argv, "j:d:Fw:n:qh", long_opts, NULL)) != -1) {
		switch (opt) {
		case 'j':
			jsonl_path = optarg;
			break;
		case 'd':
			log_dir = optarg;
			break;
		case 'F':
			file_out = false;
			break;
		case OPT_NO_JOURNAL:
			journal_out = false;
			break;
		case 'w':
			window_ms = strtoul(optarg, NULL, 10);
			if (window_ms == 0) {
				fprintf(stderr, "window-ms must be > 0\n");
				return 1;
			}
			break;
		case 'n':
			max_events = strtoul(optarg, NULL, 10);
			break;
		case 'q':
			text_out = false;
			break;
		case OPT_NO_LSM:
			lsm_opts.enable = false;
			break;
		case OPT_LSM_DENY:
			lsm_opts.deny = true;
			break;
		case OPT_LSM_DENY_TGID:
			lsm_opts.deny_tgid = (__u32)strtoul(optarg, NULL, 10);
			break;
		case OPT_LSM_EVERY:
			lsm_opts.log_every = true;
			break;
		case 'h':
			usage(argv[0]);
			return 0;
		default:
			usage(argv[0]);
			return 1;
		}
	}

	if (lsm_opts.deny && lsm_opts.deny_tgid == 0) {
		fprintf(stderr,
			"--lsm-deny requires --lsm-deny-tgid PID (blanket -EPERM is refused)\n");
		return 1;
	}
	if (lsm_opts.deny_tgid && !lsm_opts.deny) {
		fprintf(stderr,
			"--lsm-deny-tgid requires --lsm-deny (deny is off by default)\n");
		return 1;
	}
	if (lsm_opts.deny && !lsm_opts.enable) {
		fprintf(stderr, "--lsm-deny cannot be combined with --no-lsm\n");
		return 1;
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

	if (file_out) {
		if (ensure_log_dir(log_dir) != 0) {
			fprintf(stderr,
				"warning: cannot use log dir %s (%s); continuing without default files\n",
				log_dir, strerror(errno));
		} else {
			if (!jsonl_fp) {
				snprintf(path, sizeof(path), "%s/events.jsonl",
					 log_dir);
				jsonl_fp = fopen(path, "a");
				if (!jsonl_fp)
					fprintf(stderr, "warning: fopen %s: %s\n",
						path, strerror(errno));
			}
			snprintf(path, sizeof(path), "%s/events.log", log_dir);
			text_fp = fopen(path, "a");
			if (!text_fp)
				fprintf(stderr, "warning: fopen %s: %s\n", path,
					strerror(errno));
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

	window_map = bpf_object__find_map_by_name(obj, "window_ns_map");
	if (!window_map) {
		fprintf(stderr, "window_ns_map missing\n");
		err = -ENOENT;
		goto out;
	}
	window_ns = window_ms * 1000000ULL;
	err = bpf_map__update_elem(window_map, &key, sizeof(key), &window_ns,
				   sizeof(window_ns), BPF_ANY);
	if (err) {
		fprintf(stderr, "failed to set window_ns: %s\n", strerror(-err));
		goto out;
	}

	bpf_object__for_each_program(prog, obj) {
		const char *name = bpf_program__name(prog);
		struct bpf_link *link;

		if (nlinks >= MAX_BPF_LINKS) {
			fprintf(stderr, "too many BPF programs to attach\n");
			err = -E2BIG;
			goto out;
		}
		link = bpf_program__attach(prog);
		if (!link) {
			err = -errno;
			if (name && strcmp(name, "entropy_task_exit") == 0) {
				fprintf(stderr,
					"warning: process-exit flush not attached (%s); windows still flush on the %lums timer\n",
					strerror(-err), window_ms);
				err = 0;
				continue;
			}
			fprintf(stderr,
				"failed to attach %s: %s\n"
				"vfs_write must be a BTF-exported kernel function (typical on 5.8+ with BTF).\n",
				name ? name : "(unknown)", strerror(-err));
			goto out;
		}
		links[nlinks++] = link;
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

	lsm_opts.skip_tgid = self_tgid;
	lsm_opts.text_out = text_out;
	lsm_opts.jsonl_fp = jsonl_fp;
	err = lsm_setup(&lsm, &lsm_opts);
	if (err)
		goto out;

	signal(SIGINT, on_signal);
	signal(SIGTERM, on_signal);

	fprintf(stderr,
		"entropy-guard: log-only, 256-byte vfs_write samples, %lums per-tgid windows (skip tgid=%u). Ctrl-C to stop.\n",
		window_ms, self_tgid);

	while (!exiting) {
		err = ring_buffer__poll(rb, 50);
		if (err == -EINTR) {
			err = 0;
			break;
		}
		if (err < 0) {
			fprintf(stderr, "ring_buffer__poll: %s\n", strerror(-err));
			break;
		}
		err = lsm_poll(&lsm, 50);
		if (err == -EINTR) {
			err = 0;
			break;
		}
		if (err < 0) {
			fprintf(stderr, "lsm ring_buffer__poll: %s\n",
				strerror(-err));
			break;
		}
		err = 0;
	}

out:
	lsm_teardown(&lsm);
	ring_buffer__free(rb);
	for (i = 0; i < nlinks; i++)
		bpf_link__destroy(links[i]);
	bpf_object__close(obj);
	if (jsonl_fp && jsonl_fp != stdout)
		fclose(jsonl_fp);
	if (text_fp)
		fclose(text_fp);
	return err ? 1 : 0;
}
