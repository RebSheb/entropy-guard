/* SPDX-License-Identifier: Dual BSD/GPL
 *
 * Load the embedded CO-RE object (no fentry attach). Skips when the kernel
 * has no BTF or the process lacks BPF privilege. Full attach is scripts/smoke.sh.
 */

#include <errno.h>
#include <stdarg.h>
#include <stdio.h>
#include <string.h>
#include <sys/resource.h>
#include <sys/stat.h>
#include <unistd.h>

#include <bpf/libbpf.h>
#include <bpf/bpf.h>

extern const unsigned char entropy_bpf_o[];
extern const unsigned int entropy_bpf_o_len;

static int libbpf_silent(enum libbpf_print_level level, const char *fmt,
			 va_list args)
{
	(void)level;
	(void)fmt;
	(void)args;
	return 0;
}

static int skip(const char *why)
{
	printf("SKIP: %s\n", why);
	printf("Full attach needs BTF (/sys/kernel/btf/vmlinux) and root "
	       "(or CAP_BPF + CAP_PERFMON). Run: make smoke\n");
	return 0;
}

int main(void)
{
	struct bpf_object *obj = NULL;
	struct bpf_program *prog;
	struct rlimit rlim = {
		.rlim_cur = RLIM_INFINITY,
		.rlim_max = RLIM_INFINITY,
	};
	struct stat st;
	int err;

	if (stat("/sys/kernel/btf/vmlinux", &st) != 0)
		return skip("no /sys/kernel/btf/vmlinux");

	libbpf_set_print(libbpf_silent);
	(void)setrlimit(RLIMIT_MEMLOCK, &rlim);

	obj = bpf_object__open_mem(entropy_bpf_o, entropy_bpf_o_len, NULL);
	if (!obj)
		return skip("bpf_object__open_mem failed");

	err = bpf_object__load(obj);
	if (err) {
		bpf_object__close(obj);
		if (err == -EPERM || err == -EACCES || errno == EPERM ||
		    errno == EACCES)
			return skip("insufficient privilege to load BPF");
		fprintf(stderr, "FAIL: bpf_object__load (%d): %s\n", err,
			strerror(err < 0 ? -err : err));
		return 1;
	}

	prog = bpf_object__find_program_by_name(obj, "entropy_vfs_write");
	if (!prog ||
	    !bpf_object__find_program_by_name(obj, "eg_file_permission") ||
	    !bpf_object__find_program_by_name(obj, "entropy_vfs_iter_write") ||
	    !bpf_object__find_program_by_name(obj, "entropy_task_exec") ||
	    !bpf_object__find_program_by_name(obj, "entropy_task_fork") ||
	    !bpf_object__find_program_by_name(obj, "entropy_task_exit") ||
	    !bpf_object__find_program_by_name(obj, "entropy_kernel_tgid")) {
		fprintf(stderr, "FAIL: expected BPF programs missing\n");
		bpf_object__close(obj);
		return 1;
	}
	if (!bpf_object__find_map_by_name(obj, "events") ||
	    !bpf_object__find_map_by_name(obj, "skip_tgid") ||
	    !bpf_object__find_map_by_name(obj, "scratch_map") ||
	    !bpf_object__find_map_by_name(obj, "sample_cfg") ||
	    !bpf_object__find_map_by_name(obj, "scope_cfg") ||
	    !bpf_object__find_map_by_name(obj, "magic_cache") ||
	    !bpf_object__find_map_by_name(obj, "ino_rules") ||
	    !bpf_object__find_map_by_name(obj, "canary_writer") ||
	    !bpf_object__find_map_by_name(obj, "proc_ident")) {
		fprintf(stderr, "FAIL: expected maps missing\n");
		bpf_object__close(obj);
		return 1;
	}

	printf("ok: BPF object loaded (no attach) as uid=%d\n", getuid());
	bpf_object__close(obj);
	return 0;
}
