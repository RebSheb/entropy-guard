/* SPDX-License-Identifier: Dual BSD/GPL */

#ifndef ENTROPY_GUARD_SCOPE_LOAD_H
#define ENTROPY_GUARD_SCOPE_LOAD_H

#include "scope_parse.h"

struct bpf_object;

int scope_install(struct bpf_object *obj, const struct scope_set *set);

#endif
