/* SPDX-License-Identifier: Dual BSD/GPL */

#include <stdio.h>
#include <string.h>
#include <unistd.h>

#include "ledger.h"
#include "check.h"

static void test_ops_and_top(void)
{
	struct ledger l;
	struct ledger_tgid top[LEDGER_TOP];
	unsigned n, i;

	ledger_init(&l);
	CHECK_EQ_U(ledger_note(&l, 10, 100, 1, "doc.pdf", "", LEDGER_OP_REWRITE,
			       1, "enc"),
		   0);
	CHECK_EQ_U(ledger_note(&l, 10, 101, 1, "doc.pdf", "doc.locked",
			       LEDGER_OP_RENAME, 2, "enc"),
		   0);
	CHECK_EQ_U(ledger_note(&l, 11, 200, 1, "gone.txt", "", LEDGER_OP_UNLINK,
			       3, "rm"),
		   0);
	CHECK_EQ_U(ledger_note(&l, 10, 300, 1, "/tmp/Invoice-aa.pdf", "",
			       LEDGER_OP_CANARY, 4, "enc"),
		   0);
	CHECK_EQ_U(ledger_note(&l, 10, 100, 1, "doc.pdf", "", LEDGER_OP_OPEN, 5,
			       "enc"),
		   0);
	CHECK_EQ_U(ledger_note(&l, 10, 100, 1, "doc.pdf", "",
			       LEDGER_OP_READ_OVERWRITE, 6, "enc"),
		   0);
	CHECK_EQ_U(ledger_note(&l, 10, 101, 1, "map.bin", "", LEDGER_OP_MMAP, 7,
			       "enc"),
		   0);
	CHECK_EQ_U(l.total, 7);
	CHECK_EQ_U(l.rewrites, 1);
	CHECK_EQ_U(l.renames, 1);
	CHECK_EQ_U(l.unlinks, 1);
	CHECK_EQ_U(l.canaries, 1);
	CHECK_EQ_U(l.opens, 1);
	CHECK_EQ_U(l.read_overwrites, 1);
	CHECK_EQ_U(l.mmaps, 1);
	CHECK(strcmp(ledger_op_name(LEDGER_OP_REWRITE), "rewrite") == 0, "op name");
	CHECK(strcmp(ledger_op_name(LEDGER_OP_READ_OVERWRITE), "read_overwrite") ==
		      0,
	      "read_overwrite name");

	n = ledger_top(&l, top, LEDGER_TOP);
	CHECK(n >= 2, "two tgids");
	CHECK_EQ_U(top[0].tgid, 10);
	CHECK_EQ_U(top[0].n, 6);

	for (i = 0; i < LEDGER_RECENT + 4; i++)
		ledger_note(&l, 12, 400 + i, 1, "x", "", LEDGER_OP_REWRITE, 10 + i,
			    "flood");
	CHECK_EQ_U(l.nrecent, LEDGER_RECENT);
}

static void test_from_lsm_and_file(void)
{
	struct ledger l;
	struct lsm_event e;
	char path[] = "/tmp/eg-ledger-test.jsonl";
	FILE *fp;
	char line[512];

	unlink(path);
	ledger_init(&l);
	CHECK_EQ_U(ledger_open(&l, path), 0);
	memset(&e, 0, sizeof(e));
	e.tgid = 5;
	e.inode = 77;
	e.dev = 9;
	e.op = LSM_OP_INODE_UNLINK;
	e.ktime_ns = 99;
	memcpy(e.name, "secret.odt", 11);
	memcpy(e.comm, "rm", 3);
	CHECK_EQ_U(ledger_from_lsm(&l, &e), 0);
	e.op = LSM_OP_FILE_OPEN;
	memcpy(e.name, "notes.odt", 10);
	CHECK_EQ_U(ledger_from_lsm(&l, &e), 0);
	e.op = LSM_OP_READ_OVERWRITE;
	CHECK_EQ_U(ledger_from_lsm(&l, &e), 0);
	e.op = LSM_OP_MMAP_FILE;
	CHECK_EQ_U(ledger_from_lsm(&l, &e), 0);
	ledger_close(&l);

	fp = fopen(path, "r");
	CHECK(fp != NULL, "ledger file");
	CHECK(fgets(line, sizeof(line), fp) != NULL, "ledger line");
	CHECK(strstr(line, "\"kind\":\"ledger\"") != NULL, "kind");
	CHECK(strstr(line, "\"op\":\"unlink\"") != NULL, "unlink op");
	CHECK(strstr(line, "\"inode\":77") != NULL, "inode");
	CHECK(strstr(line, "secret.odt") != NULL, "path");
	CHECK(fgets(line, sizeof(line), fp) != NULL, "open line");
	CHECK(strstr(line, "\"op\":\"open\"") != NULL, "open op");
	CHECK(fgets(line, sizeof(line), fp) != NULL, "overwrite line");
	CHECK(strstr(line, "\"op\":\"read_overwrite\"") != NULL, "overwrite op");
	CHECK(fgets(line, sizeof(line), fp) != NULL, "mmap line");
	CHECK(strstr(line, "\"op\":\"mmap\"") != NULL, "mmap op");
	fclose(fp);
	unlink(path);
}

int main(void)
{
	test_ops_and_top();
	test_from_lsm_and_file();
	return check_finish("test_ledger");
}
