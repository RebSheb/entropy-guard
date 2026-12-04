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
	struct bpf_map *cfg_map, *ino_map, *proc_map;
	struct eg_proc_rule empty_proc;
	__u32 i;
	int err;

	if (!obj || !set)
		return -EINVAL;
	cfg_map = bpf_object__find_map_by_name(obj, "scope_cfg");
	ino_map = bpf_object__find_map_by_name(obj, "ino_rules");
	proc_map = bpf_object__find_map_by_name(obj, "proc_rules");
	if (!cfg_map || !ino_map || !proc_map) {
		fprintf(stderr, "scope maps missing from BPF object\n");
		return -ENOENT;
	}
	err = bpf_map__update_elem(cfg_map, &(__u32){ 0 }, sizeof(__u32),
				   &set->cfg, sizeof(set->cfg), BPF_ANY);
	if (err)
		return err;

	for (i = 0; i < set->cfg.nino && i < EG_INO_RULES; i++) {
		err = bpf_map__update_elem(ino_map, &set->inos[i].key,
					   sizeof(set->inos[i].key),
					   &set->inos[i].kind, sizeof(__u8),
					   BPF_ANY);
		if (err)
			return err;
	}

	memset(&empty_proc, 0, sizeof(empty_proc));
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

int scope_note_canary(int ino_fd, int cfg_fd, __u32 dev, __u64 ino)
{
	struct eg_ino_key key;
	struct eg_scope_cfg cfg;
	__u32 zero = 0;
	__u8 kind = EG_PATH_CANARY;
	int err;

	if (ino_fd < 0 || !dev || !ino)
		return -EINVAL;
	memset(&key, 0, sizeof(key));
	key.dev = dev;
	key.ino = ino;
	err = bpf_map_update_elem(ino_fd, &key, &kind, BPF_ANY);
	if (err)
		return err;
	if (cfg_fd < 0)
		return 0;
	memset(&cfg, 0, sizeof(cfg));
	err = bpf_map_lookup_elem(cfg_fd, &zero, &cfg);
	if (err)
		return err;
	if (!cfg.ino_filter) {
		cfg.ino_filter = 1;
		err = bpf_map_update_elem(cfg_fd, &zero, &cfg, BPF_ANY);
	}
	return err;
}
