/* SPDX-License-Identifier: Dual BSD/GPL
 *
 * Host-first policy: Tetragon TracingPolicy shape (hook, selector, action)
 * without Kubernetes CRDs, pod selectors, or a cluster control plane.
 *
 * Copyright (c) 2026. All rights reserved. Personal project; not open source.
 */

#ifndef ENTROPY_GUARD_POLICY_H
#define ENTROPY_GUARD_POLICY_H

#include <stddef.h>
#include <stdint.h>

#include "scope.h"

#define EG_POLICY_RULES 64
#define EG_POLICY_NAME 64
#define EG_POLICY_PATH 512
#define EG_POLICY_BIN 256
#define EG_POLICY_CG 256
#define EG_POLICY_CTR 80
#define EG_POLICY_INOS 8
#define EG_POLICY_ANC 24
#define EG_POLICY_FILE_MAX (1u << 20)

enum eg_policy_hook {
	EG_HOOK_ANY = 0,
	EG_HOOK_WRITE = 1,
	EG_HOOK_REWRITE = 2,
	EG_HOOK_RENAME = 3,
	EG_HOOK_UNLINK = 4,
	EG_HOOK_CANARY = 5,
	EG_HOOK_OPEN = 6,
	EG_HOOK_READ_OVERWRITE = 7,
	EG_HOOK_MMAP = 8,
};

enum eg_policy_action {
	EG_ACT_NONE = 0,
	EG_ACT_LOG = 1,
	EG_ACT_IGNORE = 2,
	EG_ACT_SCORE = 3,
	EG_ACT_NOFREEZE = 4,
	EG_ACT_DENY = 5,
	EG_ACT_FREEZE = 6,
};

struct eg_policy_ino {
	__u32 dev;
	__u32 _pad;
	__u64 ino;
};

struct eg_policy_rule {
	char name[EG_POLICY_NAME];
	__u8 hook;
	__u8 action;
	__u8 has_path;
	__u8 has_binary;
	__u8 has_cgroup;
	__u8 has_uid;
	__u8 has_container;
	__u8 has_tgid;
	__u8 binary_prefix;
	__u8 nino;
	__u8 _pad[2];
	__u32 uid;
	__u32 tgid;
	__u64 cgroup_id;
	char path[EG_POLICY_PATH];
	char binary[EG_POLICY_BIN];
	char cgroup[EG_POLICY_CG];
	char container[EG_POLICY_CTR];
	struct eg_policy_ino inos[EG_POLICY_INOS];
};

struct policy_set {
	struct eg_policy_rule rules[EG_POLICY_RULES];
	unsigned nrules;
};

struct policy_event {
	__u8 hook;
	__u8 have_uid;
	__u8 have_cgroup;
	__u8 have_ino;
	__u8 have_unique;
	__u8 unique_capped; /* 1 if the unique-inode map was full */
	__u32 uid;
	__u32 unique_inodes;
	__u32 tgid;
	__u32 dev;
	__u64 ino;
	__u64 cgroup_id;
	const char *binary;
	const char *path;
	const char *container_id;
	const char *cgroup_path;
	const struct eg_ino_key *anc;
	__u32 nanc;
};

struct policy_match {
	int matched; /* 1 if a rule fired */
	unsigned index;
	__u8 action; /* named action from the rule */
	__u8 effective; /* observe action after inert deny/freeze */
	__u8 inert; /* 1 if deny/freeze stayed inert */
	const char *name;
};

void policy_set_init(struct policy_set *p);

int policy_parse_buffer(struct policy_set *p, const char *text);
int policy_parse_file(struct policy_set *p, const char *path);

/* Stat each path selector (and overlay upperdir / nested mountpoints). */
int policy_bind_inos(struct policy_set *p);

int policy_selector_empty(const struct eg_policy_rule *r);

/* 1 if any loaded rule names action. Used to arm scoped deny. */
int policy_has_action(const struct policy_set *p, __u8 action);

/* 1 if the rule is scoped to one kernel tgid (tgid selector present). */
int policy_rule_has_tgid(const struct eg_policy_rule *r);

/* 1 if the matched rule names a hard selector (binary, cgroup, uid,
 * tgid, or container). Path-only ignore does not hide a canary.
 */
int policy_selector_hard(const struct policy_set *p,
			 const struct policy_match *m);

/* Whole-component cgroup path match, same as runtime policy. */
int policy_cgroup_path_match(const char *rule, const char *event);

/* First matching rule wins. Filters inside one selector AND together.
 * No match: matched=0, effective=EG_ACT_SCORE (today's default).
 * deny/freeze stay inert unless freeze_on / deny_on.
 */
int policy_match(const struct policy_set *p, const struct policy_event *ev,
		 int freeze_on, int deny_on, struct policy_match *out);

__u8 policy_effective_action(__u8 action, int freeze_on, int deny_on);

const char *policy_hook_name(__u8 hook);
const char *policy_action_name(__u8 action);
int policy_parse_hook(const char *name, __u8 *hook);
int policy_parse_action(const char *name, __u8 *action);

/* Fill path + ancestor inodes from a known host path, or from /proc/tgid/fd. */
int policy_ancestors_from_path(const char *path, struct eg_ino_key *anc,
			       __u32 *nanc, __u32 anc_max);
int policy_resolve_fd_path(__u32 tgid, __u64 ino, __u32 dev, char *out,
			   size_t out_sz);

int policy_format_rule(const struct eg_policy_rule *r, char *out, size_t out_sz);
int policy_list(const struct policy_set *p, char *out, size_t out_sz);
int policy_normalize_path(char *dst, size_t dst_sz, const char *src);

/* Built-in areas. Compile order is this enum order: scratch ignores,
 * service-data ignores, /etc ignores then score, then documents score.
 * Canonical names: scratch, service-data, etc, documents.
 * Aliases: service, /etc, home.
 */
enum eg_policy_area {
	EG_AREA_SCRATCH = 0,
	EG_AREA_SERVICE = 1,
	EG_AREA_ETC = 2,
	EG_AREA_DOCUMENTS = 3,
	EG_AREA_COUNT = 4,
};

int policy_area_id(const char *name);
const char *policy_area_name(int id);

/* Append compiled area rules. n == 0 is a no-op. Unknown name: -EINVAL.
 * The same area twice in one call: -EEXIST. Observe actions only
 * (score and ignore). deny and freeze are not compiled.
 * Caller order does not matter; rules are appended in enum order so
 * ignores match before a broader score on another area.
 */
int policy_compile_areas(struct policy_set *p, const char *const *names,
			 unsigned n);

#endif /* ENTROPY_GUARD_POLICY_H */
