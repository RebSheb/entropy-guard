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

#include "proc.h"

extern const unsigned char entropy_bpf_o[];
extern const unsigned int entropy_bpf_o_len;
extern const unsigned char lsm_bpf_o[];
extern const unsigned int lsm_bpf_o_len;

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

	{
		struct bpf_object *lsm = NULL;
		struct bpf_map *ent_map, *lsm_map;
		struct eg_proc_ident in, out;
		__u32 key = 4242;
		int ent_fd, lsm_fd;

		ent_map = bpf_object__find_map_by_name(obj, "proc_ident");
		ent_fd = ent_map ? bpf_map__fd(ent_map) : -1;
		lsm = bpf_object__open_mem(lsm_bpf_o, lsm_bpf_o_len, NULL);
		if (!lsm || ent_fd < 0) {
			fprintf(stderr, "FAIL: LSM object or entropy proc_ident missing\n");
			bpf_object__close(lsm);
			bpf_object__close(obj);
			return 1;
		}
		lsm_map = bpf_object__find_map_by_name(lsm, "proc_ident");
		if (!lsm_map || bpf_map__reuse_fd(lsm_map, ent_fd) != 0) {
			fprintf(stderr, "FAIL: LSM proc_ident reuse\n");
			bpf_object__close(lsm);
			bpf_object__close(obj);
			return 1;
		}
		err = bpf_object__load(lsm);
		if (err) {
			fprintf(stderr, "FAIL: LSM bpf_object__load (%d): %s\n", err,
				strerror(err < 0 ? -err : err));
			bpf_object__close(lsm);
			bpf_object__close(obj);
			return 1;
		}
		if (!bpf_object__find_program_by_name(lsm, "eg_file_permission") ||
		    !bpf_object__find_program_by_name(lsm, "eg_inode_unlink") ||
		    !bpf_object__find_program_by_name(lsm, "eg_inode_rename") ||
		    !bpf_object__find_program_by_name(lsm, "eg_file_open") ||
		    !bpf_object__find_program_by_name(lsm, "eg_mmap_file") ||
		    !bpf_object__find_map_by_name(lsm, "read_opens") ||
		    !bpf_object__find_map_by_name(lsm, "lsm_pol_cfg") ||
		    !bpf_object__find_map_by_name(lsm, "lsm_pol_rules") ||
		    !bpf_object__find_map_by_name(lsm, "lsm_pol_inos")) {
			fprintf(stderr, "FAIL: expected LSM programs or maps missing\n");
			bpf_object__close(lsm);
			bpf_object__close(obj);
			return 1;
		}
		lsm_map = bpf_object__find_map_by_name(lsm, "proc_ident");
		lsm_fd = lsm_map ? bpf_map__fd(lsm_map) : -1;
		memset(&in, 0, sizeof(in));
		in.tgid = key;
		in.start_ns = 7;
		memcpy(in.exe, "/usr/bin/shared", 16);
		if (lsm_fd < 0 ||
		    bpf_map_update_elem(ent_fd, &key, &in, BPF_ANY) != 0 ||
		    bpf_map_lookup_elem(lsm_fd, &key, &out) != 0 ||
		    out.start_ns != 7 || strcmp(out.exe, "/usr/bin/shared") != 0) {
			fprintf(stderr, "FAIL: shared proc_ident map\n");
			bpf_object__close(lsm);
			bpf_object__close(obj);
			return 1;
		}
		bpf_object__close(lsm);
	}

	printf("ok: BPF object loaded (no attach) as uid=%d\n", getuid());
	bpf_object__close(obj);
	return 0;
}
