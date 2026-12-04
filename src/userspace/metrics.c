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

#include "metrics.h"

#define METRICS_BODY 65536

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

static void answer(int fd, int code, const char *reason, const char *body)
{
	char hdr[256];
	size_t blen = body ? strlen(body) : 0;
	int n;

	n = snprintf(hdr, sizeof(hdr),
		     "HTTP/1.0 %d %s\r\n"
		     "Content-Type: text/plain; charset=utf-8\r\n"
		     "Connection: close\r\n"
		     "Content-Length: %zu\r\n"
		     "\r\n",
		     code, reason, blen);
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
};

static struct metrics_srv srv = { .listen_fd = -1 };

static void serve_one(int fd)
{
	char req[512];
	char body[METRICS_BODY];
	struct telemetry snap;
	struct pollfd pfd;
	int flags;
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
	memset(&snap, 0, sizeof(snap));
	if (srv.snap)
		srv.snap(&snap, srv.user);
	if (strncmp(req, "GET /metrics", 12) == 0) {
		telemetry_render_metrics(&snap, body, sizeof(body));
		answer(fd, 200, "OK", body);
	} else if (strncmp(req, "GET /status", 11) == 0) {
		telemetry_render_status(&snap, body, sizeof(body));
		answer(fd, 200, "OK", body);
	} else {
		answer(fd, 404, "Not Found", "not found\n");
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
