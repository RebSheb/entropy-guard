/* SPDX-License-Identifier: Dual BSD/GPL
 *
 * Compiled host-policy layout for in-kernel LSM deny.
 * Shared by the LSM object and userspace. Deny stays off until
 * userspace sets armed=1 (explicit --lsm-deny, or --freeze-deny
 * together with --freeze).
 *
 * Copyright (c) 2026. All rights reserved. Personal project; not open source.
 */

#ifndef ENTROPY_GUARD_LSM_POLICY_H
#define ENTROPY_GUARD_LSM_POLICY_H

#ifndef __u8
typedef unsigned char __u8;
typedef unsigned short __u16;
typedef unsigned int __u32;
typedef unsigned long long __u64;
#endif

#define LSM_POL_RULES 64
#define LSM_POL_INOS 8
#define LSM_POL_ANC 24
#define LSM_POL_BIN 256
#define LSM_POL_CG 256
#define LSM_POL_CTR 80
#define LSM_POL_COMP 8
#define LSM_POL_COMP_LEN 32

/* Same numbers as enum eg_policy_hook / eg_policy_action. */
#define LSM_HOOK_ANY 0
#define LSM_HOOK_WRITE 1
#define LSM_HOOK_REWRITE 2
#define LSM_HOOK_RENAME 3
#define LSM_HOOK_UNLINK 4
#define LSM_ACT_DENY 5

/* Host / non-container sentinel stored in lsm_pol_ctr. */
#define LSM_POL_HOST_CTR "-"

/* hook: write also applies to LSM file_permission (rewrite). */
static inline int lsm_hook_matches(__u8 rule_hook, __u8 event_hook)
{
	if (rule_hook == LSM_HOOK_ANY || rule_hook == event_hook)
		return 1;
	if (event_hook == LSM_HOOK_REWRITE && rule_hook == LSM_HOOK_WRITE)
		return 1;
	return 0;
}

/* 1 if an unevaluable rule must abort the rest of the first-match loop.
 * Deny fails open for that rule only so a later deny can still fire.
 */
static inline int lsm_uneval_aborts(__u8 action)
{
	return action != LSM_ACT_DENY;
}

struct lsm_pol_cfg {
	__u32 nrules;
	__u32 armed; /* 0 = observe-only. 1 = first matching deny returns -EPERM */
	__u32 check_binary;
	__u32 check_path;
};

struct lsm_pol_rule {
	__u8 hook;
	__u8 action;
	__u8 has_path;
	__u8 has_binary;
	__u8 has_cgroup;
	__u8 has_uid;
	__u8 has_container;
	__u8 has_tgid;
	__u8 binary_prefix;
	__u8 binary_n;
	__u8 nino;
	__u8 cgroup_eval; /* 1 if kernel can match this cgroup selector */
	__u8 binary_eval; /* 1 if binary hash was compiled */
	__u8 _pad[3];
	__u32 uid;
	__u32 tgid;
	__u64 cgroup_id;
	__u64 binary_hash;
	char cgroup[LSM_POL_CG];
	char container[LSM_POL_CTR];
};

struct lsm_pol_ino_key {
	__u32 rule;
	__u32 dev;
	__u64 ino;
};

struct lsm_pol_cg_key {
	__u32 rule;
	__u32 _pad;
	__u64 cgroup_id;
};

#endif /* ENTROPY_GUARD_LSM_POLICY_H */
