/* SPDX-License-Identifier: Dual BSD/GPL */

#ifndef ENTROPY_GUARD_SCOPE_LOAD_H
#define ENTROPY_GUARD_SCOPE_LOAD_H

#include "scope_parse.h"

struct bpf_object;

int scope_install(struct bpf_object *obj, const struct scope_set *set);

/* Mark a canary file or its directory in the inode map and turn the filter on.
 * Does not bump nwatch_ino. dev and ino are kernel values.
 */
int scope_note_canary(int ino_fd, int cfg_fd, __u32 dev, __u64 ino);

#endif
