/* SPDX-License-Identifier: Dual BSD/GPL
 *
 * Localhost-only HTTP for Prometheus text and a plain status dump.
 *
 * Copyright (c) 2026. All rights reserved. Personal project; not open source.
 */

#ifndef ENTROPY_GUARD_METRICS_H
#define ENTROPY_GUARD_METRICS_H

#include "telemetry.h"

#define METRICS_DEFAULT_ADDR "127.0.0.1:9108"

/* Bind 127.0.0.1 only. Returns a non-blocking listen fd, or -1. */
int metrics_listen(const char *hostport);

/* Accept at most one pending client and answer /metrics or /status. */
void metrics_service(int listen_fd, const struct telemetry *t);

/* Print the body of GET /status. Returns 0 on success. */
int metrics_fetch_status(const char *hostport);

#endif /* ENTROPY_GUARD_METRICS_H */
