/* SPDX-License-Identifier: Dual BSD/GPL
 *
 * Loopback dashboard HTML and bounded tails of JSONL / ledger files.
 * The write path does not render this page.
 *
 * Copyright (c) 2026. All rights reserved. Personal project; not open source.
 */

#ifndef ENTROPY_GUARD_DASHBOARD_H
#define ENTROPY_GUARD_DASHBOARD_H

#include <stddef.h>

#define DASH_TAIL_BYTES 32768

/* Static HTML for GET /. Never NULL. */
const char *dashboard_html(void);

/* Copy the last complete lines of path into buf, at most cap-1 bytes of
 * file data (DASH_TAIL_BYTES max). Missing or empty files yield an empty
 * string. Returns bytes written, or 0.
 */
size_t dashboard_tail_file(const char *path, char *buf, size_t cap);

#endif /* ENTROPY_GUARD_DASHBOARD_H */
