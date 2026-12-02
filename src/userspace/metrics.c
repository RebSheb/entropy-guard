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

int metrics_listen(const char *hostport)
{
	struct sockaddr_in addr;
	int fd, on = 1, flags, err;

	err = parse_loopback(hostport, &addr);
	if (err)
		return err;
	fd = socket(AF_INET, SOCK_STREAM, 0);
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
	if (listen(fd, 4) != 0) {
		err = -errno;
		close(fd);
		return err;
	}
	flags = fcntl(fd, F_GETFL, 0);
	if (flags >= 0)
		fcntl(fd, F_SETFL, flags | O_NONBLOCK);
	return fd;
}

static void write_all(int fd, const char *buf, size_t n)
{
	size_t off = 0;

	while (off < n) {
		ssize_t w = write(fd, buf + off, n - off);

		if (w < 0) {
			if (errno == EINTR)
				continue;
			return;
		}
		if (w == 0)
			return;
		off += (size_t)w;
	}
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
	write_all(fd, hdr, (size_t)n);
	if (blen)
		write_all(fd, body, blen);
}

void metrics_service(int listen_fd, const struct telemetry *t)
{
	char req[512];
	char body[METRICS_BODY];
	struct timeval tv;
	int fd, flags;
	ssize_t n;

	if (listen_fd < 0 || !t)
		return;
	fd = accept(listen_fd, NULL, NULL);
	if (fd < 0)
		return;
	tv.tv_sec = 0;
	tv.tv_usec = 200000;
	setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
	flags = fcntl(fd, F_GETFL, 0);
	if (flags >= 0)
		fcntl(fd, F_SETFL, flags & ~O_NONBLOCK);
	n = read(fd, req, sizeof(req) - 1);
	if (n < 0)
		n = 0;
	req[n] = '\0';
	if (strncmp(req, "GET /metrics", 12) == 0) {
		telemetry_render_metrics(t, body, sizeof(body));
		answer(fd, 200, "OK", body);
	} else if (strncmp(req, "GET /status", 11) == 0) {
		telemetry_render_status(t, body, sizeof(body));
		answer(fd, 200, "OK", body);
	} else {
		answer(fd, 404, "Not Found", "not found\n");
	}
	close(fd);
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
		write_all(fd, req, (size_t)n);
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
