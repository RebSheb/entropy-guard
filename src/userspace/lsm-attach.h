/* SPDX-License-Identifier: Dual BSD/GPL
 *
 * Load / attach / poll the BPF LSM object (observe-only by default).
 */

#ifndef ENTROPY_GUARD_LSM_ATTACH_H
#define ENTROPY_GUARD_LSM_ATTACH_H

#include <stdbool.h>
#include <stdio.h>
#include <stdint.h>

#include "lsm.h"

struct bpf_object;
struct bpf_link;
struct ring_buffer;

#define LSM_MAX_LINKS 8

typedef void (*lsm_event_fn)(void *user, const struct lsm_event *e);

struct lsm_opts {
	__u32 skip_tgid;
	bool enable;	 /* false = --no-lsm */
	bool deny;	 /* --lsm-deny (off by default) */
	__u32 deny_tgid; /* --lsm-deny-tgid; required if deny */
	bool log_every;	 /* --lsm-every */
	bool text_out;
	FILE *jsonl_fp;
	lsm_event_fn on_event; /* optional userspace scoring hook */
	void *on_event_user;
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
	__u32 skip_tgid;
	lsm_event_fn on_event;
	void *on_event_user;
};

int lsm_setup(struct lsm_state *st, const struct lsm_opts *opts);
int lsm_poll(struct lsm_state *st, int timeout_ms);
void lsm_teardown(struct lsm_state *st);
/* Scoped -EPERM for one kernel tgid (same map as --lsm-deny). tgid 0 refused. */
int lsm_set_deny_tgid(struct lsm_state *st, __u32 tgid);

#endif /* ENTROPY_GUARD_LSM_ATTACH_H */
