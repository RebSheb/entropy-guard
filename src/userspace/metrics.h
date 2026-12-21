/* SPDX-License-Identifier: Dual BSD/GPL
 *
 * Localhost-only HTTP for the dashboard, Prometheus text, and status.
 *
 * Copyright (c) 2026. All rights reserved. Personal project; not open source.
 */

#ifndef ENTROPY_GUARD_METRICS_H
#define ENTROPY_GUARD_METRICS_H

#include "telemetry.h"

#define METRICS_DEFAULT_ADDR "127.0.0.1:9108"

/* Copy telemetry for a scrape. Called from the metrics thread.
 * scrape is 1 only for GET /metrics, so a dashboard poll does not count
 * as a Prometheus scrape.
 */
typedef void (*metrics_snap_fn)(struct telemetry *dst, void *user, int scrape);

/* Paths tailed by GET /events and GET /ledger. Empty or NULL means the
 * file is off. Call before metrics_start. The metrics thread only reads.
 */
void metrics_set_logs(const char *jsonl_path, const char *ledger_path);

/* Bind 127.0.0.1 and serve /, /dashboard.json, /metrics, /status, /events,
 * and /ledger on a separate thread so a hung client cannot stall the
 * ring-buffer loop. Host must be loopback. Returns 0, or -errno.
 */
int metrics_start(const char *hostport, metrics_snap_fn snap, void *user);
void metrics_stop(void);

/* Print the body of GET /status. Returns 0 on success. */
int metrics_fetch_status(const char *hostport);

#endif /* ENTROPY_GUARD_METRICS_H */
