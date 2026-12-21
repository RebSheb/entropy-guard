/* SPDX-License-Identifier: Dual BSD/GPL
 *
 * Tiny localhost HTTP. JSONL remains the durable log.
 *
 * Copyright (c) 2026. All rights reserved. Personal project; not open source.
 */

#define _GNU_SOURCE

#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <poll.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

#include "dashboard.h"
#include "metrics.h"

#define METRICS_BODY 65536
#define METRICS_PATH 512

static int parse_loopback(const char *hostport, struct sockaddr_in *addr)
{
	char host[64];
	const char *colon;
	unsigned long port;
	char *end = NULL;

	if (!hostport || !addr)
		return -EINVAL;
	memset(addr, 0, sizeof(*addr));
	addr->sin_family = AF_INET;
	colon = strrchr(hostport, ':');
	if (!colon || colon == hostport || !colon[1])
		return -EINVAL;
	if ((size_t)(colon - hostport) >= sizeof(host))
		return -ENAMETOOLONG;
	memcpy(host, hostport, (size_t)(colon - hostport));
	host[colon - hostport] = '\0';
	port = strtoul(colon + 1, &end, 10);
	if (!end || *end || port == 0 || port > 65535)
		return -EINVAL;
	if (strcmp(host, "127.0.0.1") != 0 && strcmp(host, "localhost") != 0)
		return -EPERM;
	addr->sin_port = htons((unsigned short)port);
	addr->sin_addr.s_addr = htonl(INADDR_LOOPBACK);
	return 0;
}

static int listen_loopback(const char *hostport)
{
	struct sockaddr_in addr;
	int fd, on = 1, flags, err;

	err = parse_loopback(hostport, &addr);
	if (err)
		return err;
	fd = socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0);
	if (fd < 0)
		return -errno;
	if (setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &on, sizeof(on)) != 0) {
		err = -errno;
		close(fd);
		return err;
	}
	if (bind(fd, (struct sockaddr *)&addr, sizeof(addr)) != 0) {
		err = -errno;
		close(fd);
		return err;
	}
	if (listen(fd, 8) != 0) {
		err = -errno;
		close(fd);
		return err;
	}
	flags = fcntl(fd, F_GETFL, 0);
	if (flags >= 0)
		fcntl(fd, F_SETFL, flags | O_NONBLOCK);
	return fd;
}

/* Bounded so a client that never reads is closed instead of blocking. */
static int write_budget(int fd, const char *buf, size_t n)
{
	size_t off = 0;

	while (off < n) {
		struct pollfd pfd;
		ssize_t w;

		pfd.fd = fd;
		pfd.events = POLLOUT;
		if (poll(&pfd, 1, 200) <= 0)
			return -1;
		w = write(fd, buf + off, n - off);
		if (w < 0) {
			if (errno == EINTR)
				continue;
			return -1;
		}
		if (w == 0)
			return -1;
		off += (size_t)w;
	}
	return 0;
}

static void answer(int fd, int code, const char *reason, const char *ctype,
		   const char *body)
{
	char hdr[768];
	size_t blen = body ? strlen(body) : 0;
	int n;

	if (!ctype)
		ctype = "text/plain; charset=utf-8";
	n = snprintf(hdr, sizeof(hdr),
		     "HTTP/1.0 %d %s\r\n"
		     "Content-Type: %s\r\n"
		     "Cache-Control: no-store\r\n"
		     "X-Content-Type-Options: nosniff\r\n"
		     "X-Frame-Options: DENY\r\n"
		     "Content-Security-Policy: default-src 'none'; "
		     "script-src 'unsafe-inline'; style-src 'unsafe-inline'; "
		     "connect-src 'self'; img-src 'self'; base-uri 'none'; "
		     "form-action 'none'; frame-ancestors 'none'\r\n"
		     "Connection: close\r\n"
		     "Content-Length: %zu\r\n"
		     "\r\n",
		     code, reason, ctype, blen);
	if (n < 0)
		return;
	if (write_budget(fd, hdr, (size_t)n) != 0)
		return;
	if (blen)
		(void)write_budget(fd, body, blen);
}

struct metrics_srv {
	int listen_fd;
	metrics_snap_fn snap;
	void *user;
	pthread_t thr;
	int started;
	volatile int stop;
	char jsonl_path[METRICS_PATH];
	char ledger_path[METRICS_PATH];
};

static struct metrics_srv srv = { .listen_fd = -1 };

static int req_is(const char *req, const char *path)
{
	size_t n;

	if (!req || !path || strncmp(req, "GET ", 4) != 0)
		return 0;
	n = strlen(path);
	if (strncmp(req + 4, path, n) != 0)
		return 0;
	return req[4 + n] == ' ' || req[4 + n] == '?' || req[4 + n] == '\r' ||
	       req[4 + n] == '\0';
}

static int host_port_ok(const char *p)
{
	if (!p || !*p)
		return 1;
	if (*p != ':')
		return 0;
	p++;
	if (!*p)
		return 0;
	for (; *p; p++) {
		if (*p < '0' || *p > '9')
			return 0;
	}
	return 1;
}

static int host_allowed(const char *req)
{
	const char *p, *end;
	char host[80];
	size_t n = 0;

	if (!req)
		return 0;
	p = req;
	while (*p) {
		if ((p == req || p[-1] == '\n') &&
		    (p[0] == 'H' || p[0] == 'h') &&
		    (p[1] == 'O' || p[1] == 'o') &&
		    (p[2] == 'S' || p[2] == 's') &&
		    (p[3] == 'T' || p[3] == 't') && p[4] == ':') {
			p += 5;
			while (*p == ' ' || *p == '\t')
				p++;
			end = p;
			while (*end && *end != '\r' && *end != '\n')
				end++;
			while (end > p && (end[-1] == ' ' || end[-1] == '\t'))
				end--;
			n = (size_t)(end - p);
			if (n == 0 || n >= sizeof(host))
				return 0;
			memcpy(host, p, n);
			host[n] = '\0';
			if (strncmp(host, "127.0.0.1", 9) == 0)
				return host_port_ok(host + 9);
			if (strncmp(host, "localhost", 9) == 0)
				return host_port_ok(host + 9);
			if (strncmp(host, "[::1]", 5) == 0)
				return host_port_ok(host + 5);
			return 0;
		}
		p++;
	}
	return 0;
}

void metrics_set_logs(const char *jsonl_path, const char *ledger_path)
{
	srv.jsonl_path[0] = '\0';
	srv.ledger_path[0] = '\0';
	if (jsonl_path && jsonl_path[0] && strcmp(jsonl_path, "-") != 0)
		snprintf(srv.jsonl_path, sizeof(srv.jsonl_path), "%s", jsonl_path);
	if (ledger_path && ledger_path[0])
		snprintf(srv.ledger_path, sizeof(srv.ledger_path), "%s",
			 ledger_path);
}

static void serve_one(int fd)
{
	char req[2048];
	char body[METRICS_BODY];
	struct telemetry snap;
	struct pollfd pfd;
	int flags;
	int scrape;
	ssize_t n;

	flags = fcntl(fd, F_GETFL, 0);
	if (flags >= 0)
		fcntl(fd, F_SETFL, flags | O_NONBLOCK);
	pfd.fd = fd;
	pfd.events = POLLIN;
	if (poll(&pfd, 1, 200) <= 0) {
		close(fd);
		return;
	}
	n = read(fd, req, sizeof(req) - 1);
	if (n < 0)
		n = 0;
	req[n] = '\0';
	if (!host_allowed(req)) {
		answer(fd, 403, "Forbidden", "text/plain; charset=utf-8",
		       "loopback host required\n");
		close(fd);
		return;
	}
	scrape = req_is(req, "/metrics");
	memset(&snap, 0, sizeof(snap));
	if (srv.snap)
		srv.snap(&snap, srv.user, scrape);
	if (scrape) {
		telemetry_render_metrics(&snap, body, sizeof(body));
		answer(fd, 200, "OK", "text/plain; charset=utf-8", body);
	} else if (req_is(req, "/status")) {
		telemetry_render_status(&snap, body, sizeof(body));
		answer(fd, 200, "OK", "text/plain; charset=utf-8", body);
	} else if (req_is(req, "/dashboard.json")) {
		telemetry_render_json(&snap, body, sizeof(body));
		answer(fd, 200, "OK", "application/json; charset=utf-8", body);
	} else if (req_is(req, "/events")) {
		dashboard_tail_file(srv.jsonl_path, body, sizeof(body));
		answer(fd, 200, "OK", "application/x-ndjson; charset=utf-8",
		       body);
	} else if (req_is(req, "/ledger")) {
		dashboard_tail_file(srv.ledger_path, body, sizeof(body));
		answer(fd, 200, "OK", "application/x-ndjson; charset=utf-8",
		       body);
	} else if (req_is(req, "/") || req_is(req, "/index.html")) {
		answer(fd, 200, "OK", "text/html; charset=utf-8",
		       dashboard_html());
	} else if (req_is(req, "/favicon.ico")) {
		answer(fd, 204, "No Content", "image/x-icon", "");
	} else {
		answer(fd, 404, "Not Found", "text/plain; charset=utf-8",
		       "not found\n");
	}
	close(fd);
}

static void *metrics_thread(void *arg)
{
	(void)arg;
	while (!srv.stop) {
		struct pollfd pfd;
		int fd;

		pfd.fd = srv.listen_fd;
		pfd.events = POLLIN;
		if (poll(&pfd, 1, 200) <= 0)
			continue;
		fd = accept4(srv.listen_fd, NULL, NULL, SOCK_CLOEXEC | SOCK_NONBLOCK);
		if (fd < 0)
			continue;
		serve_one(fd);
	}
	return NULL;
}

int metrics_start(const char *hostport, metrics_snap_fn snap, void *user)
{
	int fd, err;

	if (srv.started)
		return 0;
	fd = listen_loopback(hostport);
	if (fd < 0)
		return fd;
	srv.listen_fd = fd;
	srv.snap = snap;
	srv.user = user;
	srv.stop = 0;
	err = pthread_create(&srv.thr, NULL, metrics_thread, NULL);
	if (err) {
		close(fd);
		srv.listen_fd = -1;
		return -err;
	}
	srv.started = 1;
	return 0;
}

void metrics_stop(void)
{
	if (!srv.started)
		return;
	srv.stop = 1;
	pthread_join(srv.thr, NULL);
	if (srv.listen_fd >= 0)
		close(srv.listen_fd);
	srv.listen_fd = -1;
	srv.started = 0;
}

int metrics_fetch_status(const char *hostport)
{
	struct sockaddr_in addr;
	char buf[METRICS_BODY];
	char req[128];
	size_t got = 0;
	const char *body;
	int fd, err, n;

	err = parse_loopback(hostport ? hostport : METRICS_DEFAULT_ADDR, &addr);
	if (err) {
		fprintf(stderr, "metrics address must be 127.0.0.1:PORT (%s)\n",
			strerror(-err));
		return 1;
	}
	fd = socket(AF_INET, SOCK_STREAM, 0);
	if (fd < 0) {
		perror("socket");
		return 1;
	}
	if (connect(fd, (struct sockaddr *)&addr, sizeof(addr)) != 0) {
		fprintf(stderr,
			"cannot reach %s (%s). Is entropy-guard running with metrics?\n",
			hostport ? hostport : METRICS_DEFAULT_ADDR, strerror(errno));
		close(fd);
		return 1;
	}
	n = snprintf(req, sizeof(req),
		     "GET /status HTTP/1.0\r\nHost: 127.0.0.1\r\n\r\n");
	if (n > 0)
		(void)write_budget(fd, req, (size_t)n);
	while (got + 1 < sizeof(buf)) {
		ssize_t r = read(fd, buf + got, sizeof(buf) - 1 - got);

		if (r < 0) {
			if (errno == EINTR)
				continue;
			break;
		}
		if (r == 0)
			break;
		got += (size_t)r;
	}
	close(fd);
	buf[got] = '\0';
	body = strstr(buf, "\r\n\r\n");
	if (!body) {
		fprintf(stderr, "short reply from metrics endpoint\n");
		return 1;
	}
	fputs(body + 4, stdout);
	if (got && buf[got - 1] != '\n')
		fputc('\n', stdout);
	return 0;
}
