/* SPDX-License-Identifier: Dual BSD/GPL
 *
 * Copy a parsed scope_set into the entropy probe maps.
 *
 * Copyright (c) 2026. All rights reserved. Personal project; not open source.
 */

#include <errno.h>
#include <stdio.h>
#include <string.h>

#include <bpf/bpf.h>
#include <bpf/libbpf.h>

#include "scope_load.h"

int scope_install(struct bpf_object *obj, const struct scope_set *set)
{
	struct bpf_map *cfg_map, *path_map, *proc_map;
	struct eg_path_rule empty_path;
	struct eg_proc_rule empty_proc;
	__u32 i;
	int err;

	if (!obj || !set)
		return -EINVAL;
	cfg_map = bpf_object__find_map_by_name(obj, "scope_cfg");
	path_map = bpf_object__find_map_by_name(obj, "path_rules");
	proc_map = bpf_object__find_map_by_name(obj, "proc_rules");
	if (!cfg_map || !path_map || !proc_map) {
		fprintf(stderr, "scope maps missing from BPF object\n");
		return -ENOENT;
	}
	err = bpf_map__update_elem(cfg_map, &(__u32){ 0 }, sizeof(__u32),
				   &set->cfg, sizeof(set->cfg), BPF_ANY);
	if (err)
		return err;

	memset(&empty_path, 0, sizeof(empty_path));
	memset(&empty_proc, 0, sizeof(empty_proc));
	for (i = 0; i < EG_SCOPE_RULES; i++) {
		const struct eg_path_rule *r =
			(i < set->cfg.npath) ? &set->paths[i] : &empty_path;

		err = bpf_map__update_elem(path_map, &i, sizeof(i), r, sizeof(*r),
					   BPF_ANY);
		if (err)
			return err;
	}
	for (i = 0; i < EG_PROC_RULES; i++) {
		const struct eg_proc_rule *r =
			(i < set->cfg.nproc) ? &set->procs[i] : &empty_proc;

		err = bpf_map__update_elem(proc_map, &i, sizeof(i), r, sizeof(*r),
					   BPF_ANY);
		if (err)
			return err;
	}
	return 0;
}
