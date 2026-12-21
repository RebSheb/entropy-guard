/* SPDX-License-Identifier: Dual BSD/GPL */

#define _GNU_SOURCE

#include <arpa/inet.h>
#include <netinet/in.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

#include "metrics.h"
#include "telemetry.h"
#include "check.h"

static struct telemetry g_snap;

static void snap(struct telemetry *dst, void *user, int scrape)
{
	(void)user;
	if (dst)
		*dst = g_snap;
	if (scrape)
		g_snap.last_scrape_s = 99;
}

static int http_get(const char *hostport, const char *path, char *buf, size_t cap)
{
	struct sockaddr_in addr;
	char req[128];
	const char *colon;
	size_t got = 0;
	int fd, n;

	if (!hostport || !path || !buf || cap == 0)
		return -1;
	colon = strrchr(hostport, ':');
	if (!colon)
		return -1;
	memset(&addr, 0, sizeof(addr));
	addr.sin_family = AF_INET;
	addr.sin_port = htons((unsigned short)atoi(colon + 1));
	addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
	fd = socket(AF_INET, SOCK_STREAM, 0);
	if (fd < 0)
		return -1;
	if (connect(fd, (struct sockaddr *)&addr, sizeof(addr)) != 0) {
		close(fd);
		return -1;
	}
	n = snprintf(req, sizeof(req), "GET %s HTTP/1.0\r\nHost: 127.0.0.1\r\n\r\n",
		     path);
	if (n > 0)
		(void)write(fd, req, (size_t)n);
	while (got + 1 < cap) {
		ssize_t r = read(fd, buf + got, cap - 1 - got);

		if (r <= 0)
			break;
		got += (size_t)r;
	}
	close(fd);
	buf[got] = '\0';
	return (int)got;
}

static const char *body_of(char *resp)
{
	char *b = strstr(resp, "\r\n\r\n");

	return b ? b + 4 : resp;
}

int main(void)
{
	const char *addr = "127.0.0.1:19108";
	char jsonl[] = "/tmp/eg-metrics-events.jsonl";
	char ledger[] = "/tmp/eg-metrics-ledger.jsonl";
	char resp[65536];
	FILE *fp;
	struct entropy_event e;
	int err, i;

	unlink(jsonl);
	unlink(ledger);
	fp = fopen(jsonl, "w");
	CHECK(fp != NULL, "events fixture");
	fputs("{\"kind\":\"window\",\"tgid\":9,\"exe\":\"/usr/bin/dd\",\"ppid\":1,\"uid\":1000}\n",
	      fp);
	fclose(fp);
	fp = fopen(ledger, "w");
	CHECK(fp != NULL, "ledger fixture");
	fputs("{\"kind\":\"ledger\",\"tgid\":9,\"op\":\"rewrite\",\"path\":\"doc.pdf\",\"inode\":42}\n",
	      fp);
	fclose(fp);

	telemetry_init(&g_snap);
	memset(&e, 0, sizeof(e));
	e.tgid = 9;
	e.uid = 1000;
	e.cgroup_id = 42;
	e.bytes = 4096;
	e.writes = 2;
	e.samples = 1;
	e.entropy_max_mbit = 7984;
	e.ktime_ns = 1000;
	memcpy(e.comm, "dd", 3);
	telemetry_on_window(&g_snap, &e);
	telemetry_set_ident(&g_snap, 0, 9, 1, 1000, 42, "/usr/bin/dd", NULL, NULL,
			    NULL);

	metrics_set_logs(jsonl, ledger);
	err = -1;
	for (i = 0; i < 8; i++) {
		char try[32];

		snprintf(try, sizeof(try), "127.0.0.1:%d", 19108 + i);
		err = metrics_start(try, snap, NULL);
		if (err == 0) {
			addr = NULL;
			/* keep the bound address in a static via try copied below */
			{
				static char bound[32];

				snprintf(bound, sizeof(bound), "%s", try);
				addr = bound;
			}
			break;
		}
	}
	CHECK(err == 0, "metrics_start");
	if (err != 0)
		return check_finish("test_metrics");

	CHECK(http_get(addr, "/metrics", resp, sizeof(resp)) > 0, "GET /metrics");
	CHECK(strstr(resp, "HTTP/1.0 200") != NULL, "metrics 200");
	CHECK(strstr(body_of(resp), "entropy_guard_windows_total 1") != NULL,
	      "prometheus windows");
	CHECK(strstr(body_of(resp), "<html") == NULL, "metrics stays text");

	CHECK(http_get(addr, "/status", resp, sizeof(resp)) > 0, "GET /status");
	CHECK(strstr(body_of(resp), "hot tgid=9") != NULL, "status hot");
	CHECK(strstr(body_of(resp), "ident tgid=9 exe=/usr/bin/dd") != NULL,
	      "status ident");

	CHECK(http_get(addr, "/", resp, sizeof(resp)) > 0, "GET /");
	CHECK(strstr(resp, "text/html") != NULL, "dashboard content type");
	CHECK(strstr(body_of(resp), "fetch('/status'") != NULL, "dashboard html");
	CHECK(strstr(body_of(resp), "ledger.jsonl") != NULL, "dashboard ledger");

	CHECK(http_get(addr, "/events", resp, sizeof(resp)) > 0, "GET /events");
	CHECK(strstr(body_of(resp), "/usr/bin/dd") != NULL, "events tail");

	CHECK(http_get(addr, "/ledger", resp, sizeof(resp)) > 0, "GET /ledger");
	CHECK(strstr(body_of(resp), "doc.pdf") != NULL, "ledger tail");

	CHECK(http_get(addr, "/nope", resp, sizeof(resp)) > 0, "GET /nope");
	CHECK(strstr(resp, "404") != NULL, "unknown path");

	metrics_stop();
	unlink(jsonl);
	unlink(ledger);
	return check_finish("test_metrics");
}
