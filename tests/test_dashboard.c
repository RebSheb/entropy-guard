/* SPDX-License-Identifier: Dual BSD/GPL */

#define _GNU_SOURCE

#include <fcntl.h>
#include <signal.h>
#include <stdio.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#include "dashboard.h"
#include "check.h"

static void test_html(void)
{
	const char *html = dashboard_html();

	CHECK(html != NULL, "html");
	CHECK(strstr(html, "entropy-guard") != NULL, "title");
	CHECK(strstr(html, "fetch('/dashboard.json'") != NULL, "reads json snapshot");
	CHECK(strstr(html, "fetch('/status'") == NULL, "does not parse status text");
	CHECK(strstr(html, "fetch('/events'") != NULL, "reads jsonl");
	CHECK(strstr(html, "fetch('/ledger'") != NULL, "reads ledger");
	CHECK(strstr(html, "/metrics") != NULL, "metrics link");
	CHECK(strstr(html, "Freeze and deny stay off") != NULL, "observe note");
	CHECK(strstr(html, "container") != NULL, "container labels");
	CHECK(strstr(html, "h.match") != NULL, "shows matched rule");
	CHECK(strstr(html, "h.opens") != NULL, "shows window opens");
	CHECK(strstr(html, "h.ledger") != NULL, "shows last ledger op");
	CHECK(strstr(html, "o.container_name") != NULL, "jsonl uses container_name");
	CHECK(strstr(html, "o.container_name||o.name") == NULL,
	      "lsm name is not a container label");
}

static void test_tail(void)
{
	char path[] = "/tmp/eg-dash-tail.jsonl";
	char buf[256];
	FILE *fp;
	size_t n;
	int i;

	unlink(path);
	CHECK_EQ_U(dashboard_tail_file(path, buf, sizeof(buf)), 0);
	CHECK(buf[0] == '\0', "missing file empty");

	fp = fopen(path, "w");
	CHECK(fp != NULL, "create tail fixture");
	fputs("{\"kind\":\"window\",\"tgid\":9,\"exe\":\"/usr/bin/dd\"}\n", fp);
	fputs("{\"kind\":\"ledger\",\"tgid\":9,\"op\":\"rewrite\",\"path\":\"doc.pdf\"}\n",
	      fp);
	fclose(fp);

	n = dashboard_tail_file(path, buf, sizeof(buf));
	CHECK(n > 0, "tail bytes");
	CHECK(strstr(buf, "\"tgid\":9") != NULL, "tail tgid");
	CHECK(strstr(buf, "doc.pdf") != NULL, "tail ledger path");

	fp = fopen(path, "w");
	CHECK(fp != NULL, "rewrite large fixture");
	for (i = 0; i < 2000; i++)
		fprintf(fp, "{\"kind\":\"window\",\"tgid\":%d,\"n\":%d}\n", i, i);
	fclose(fp);
	n = dashboard_tail_file(path, buf, sizeof(buf));
	CHECK(n > 0, "large tail");
	CHECK(strstr(buf, "\"tgid\":0") == NULL, "dropped old prefix");
	CHECK(buf[0] == '{', "starts on a full line");
	unlink(path);
}

static void test_non_regular(void)
{
	char fifo[] = "/tmp/eg-dash-fifo";
	char target[] = "/tmp/eg-dash-target.jsonl";
	char link[] = "/tmp/eg-dash-link.jsonl";
	char buf[128];
	FILE *fp;

	unlink(fifo);
	unlink(target);
	unlink(link);
	CHECK(mkfifo(fifo, 0600) == 0, "mkfifo");
	alarm(2);
	CHECK_EQ_U(dashboard_tail_file(fifo, buf, sizeof(buf)), 0);
	alarm(0);
	CHECK(buf[0] == '\0', "fifo ignored");

	fp = fopen(target, "w");
	CHECK(fp != NULL, "symlink target");
	fputs("{\"kind\":\"ledger\",\"tgid\":9}\n", fp);
	fclose(fp);
	CHECK(symlink(target, link) == 0, "symlink");
	CHECK_EQ_U(dashboard_tail_file(link, buf, sizeof(buf)), 0);
	CHECK(buf[0] == '\0', "symlink ignored");
	CHECK(dashboard_tail_file(target, buf, sizeof(buf)) > 0, "regular file ok");

	unlink(fifo);
	unlink(target);
	unlink(link);
}

int main(void)
{
	signal(SIGALRM, SIG_DFL);
	test_html();
	test_tail();
	test_non_regular();
	return check_finish("test_dashboard");
}
