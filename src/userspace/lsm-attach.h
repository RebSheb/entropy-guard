/* SPDX-License-Identifier: Dual BSD/GPL
 *
 * Load / attach / poll the BPF LSM object (observe-only by default).
 */

#ifndef ENTROPY_GUARD_LSM_ATTACH_H
#define ENTROPY_GUARD_LSM_ATTACH_H

#include <stdbool.h>
#include <stddef.h>
#include <stdio.h>
#include <stdint.h>

#include "lsm.h"
#include "policy.h"

struct bpf_object;
struct bpf_link;
struct ring_buffer;

#define LSM_MAX_LINKS 8

typedef void (*lsm_event_fn)(void *user, const struct lsm_event *e);
typedef void (*lsm_ident_fn)(void *user, __u32 tgid, char *exe, size_t exe_sz,
			     __u32 *ppid);

struct lsm_opts {
	__u32 skip_tgid;
	bool enable;	 /* false = --no-lsm */
	bool deny;	 /* --lsm-deny, or policy deny armed by freeze-deny */
	__u32 deny_tgid; /* --lsm-deny-tgid; optional when policy names deny */
	bool log_every;	 /* --lsm-every */
	bool text_out;
	FILE *jsonl_fp;
	lsm_event_fn on_event; /* optional userspace scoring hook */
	void *on_event_user;
	lsm_ident_fn ident; /* optional process-cache lookup for logs */
	void *ident_user;
	int proc_ident_fd; /* reuse entropy proc_ident map, or -1 */
	int proc_ok; /* 1 if /proc/<tgid> matches kernel tgid */
};

struct lsm_state {
	struct bpf_object *obj;
	struct bpf_link *links[LSM_MAX_LINKS];
	int nlinks;
	struct ring_buffer *rb;
	bool text_out;
	FILE *jsonl_fp;
	int attached; /* 1 if at least one LSM hook attached */
	int cfg_fd;
	int deny_fd;
	int drops_fd;
	int proc_fd;
	int pol_cfg_fd;
	int pol_rules_fd;
	int pol_inos_fd;
	int pol_cgroups_fd;
	int pol_ctr_fd;
	__u32 skip_tgid;
	lsm_event_fn on_event;
	void *on_event_user;
	lsm_ident_fn ident;
	void *ident_user;
	int proc_ok;
};

int lsm_setup(struct lsm_state *st, const struct lsm_opts *opts);
int lsm_poll(struct lsm_state *st, int timeout_ms);
void lsm_teardown(struct lsm_state *st);
/* Insert tgid into deny_tgids. expiry_ns 0 stays until lsm_deny_del.
 * Also sets lsm_cfg.deny. tgid 0 and the daemon tgid are refused.
 */
int lsm_deny_add(struct lsm_state *st, __u32 tgid, __u64 expiry_ns);
int lsm_deny_del(struct lsm_state *st, __u32 tgid);
/* Copy loaded policy into LSM maps. armed=0 leaves deny inert. */
int lsm_policy_install(struct lsm_state *st, const struct policy_set *p,
		       int armed);
/* Remember a live cgroup id for prefix selectors and container ids. */
int lsm_policy_note_cgroup(struct lsm_state *st, const struct policy_set *p,
			   __u64 cgroup_id, const char *cgroup_path,
			   const char *container_id);
/* Cumulative ringbuf reserves that failed. */
int lsm_drops_read(struct lsm_state *st, __u64 *out);

#endif /* ENTROPY_GUARD_LSM_ATTACH_H */
