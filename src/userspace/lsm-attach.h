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

struct lsm_opts {
	__u32 skip_tgid;
	bool enable;	 /* false = --no-lsm */
	bool deny;	 /* --lsm-deny (off by default) */
	__u32 deny_tgid; /* --lsm-deny-tgid; required if deny */
	bool log_every;	 /* --lsm-every */
	bool text_out;
	FILE *jsonl_fp;
};

struct lsm_state {
	struct bpf_object *obj;
	struct bpf_link *links[LSM_MAX_LINKS];
	int nlinks;
	struct ring_buffer *rb;
	bool text_out;
	FILE *jsonl_fp;
	int attached; /* 1 if at least one LSM hook attached */
};

int lsm_setup(struct lsm_state *st, const struct lsm_opts *opts);
int lsm_poll(struct lsm_state *st, int timeout_ms);
void lsm_teardown(struct lsm_state *st);

#endif /* ENTROPY_GUARD_LSM_ATTACH_H */
