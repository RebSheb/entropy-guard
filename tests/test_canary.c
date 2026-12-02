/* SPDX-License-Identifier: Dual BSD/GPL
 *
 * Canary name + inode matching. Creates files under /tmp; no BPF.
 */

#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#include "canary.h"
#include "check.h"

static void test_name_mark(void)
{
	CHECK(canary_name_is_ours("/tmp/.eg-canary-deadbeef-DO-NOT-TOUCH.egcanary"),
	      "canonical decoy name");
	CHECK(canary_name_is_ours("eg-canary-aa-DO-NOT-TOUCH.egcanary"),
	      "basename without leading dot still matches mark+suffix");
	CHECK(!canary_name_is_ours("/home/rob/photos/vacation.jpg"),
	      "ordinary file");
	CHECK(!canary_name_is_ours("/tmp/.eg-canary-x"), "missing suffix");
}

static void test_inode_match(void)
{
	struct canary_set set;
	struct canary *hit;
	struct lsm_event e;

	canary_set_init(&set);
	set.n = 1;
	set.items[0].live = 1;
	set.items[0].ino = 4242;
	set.items[0].dev = 0x1234;
	snprintf(set.items[0].path, sizeof(set.items[0].path),
		 "/tmp/.eg-canary-test-DO-NOT-TOUCH.egcanary");

	hit = canary_match_inode(&set, 4242, 0x1234, 99);
	CHECK(hit == &set.items[0], "inode+dev");
	CHECK_EQ_U(hit->last_tgid, 99);

	CHECK(canary_match_inode(&set, 4242, 0, 0) == &set.items[0],
	      "dev 0 on event still matches");
	CHECK(canary_match_inode(&set, 1, 0x1234, 0) == NULL, "wrong ino");
	CHECK(canary_match_inode(&set, 4242, 0x9999, 0) == NULL, "wrong dev");

	memset(&e, 0, sizeof(e));
	e.inode = 4242;
	e.dev = 0x1234;
	e.tgid = 7;
	CHECK(canary_match_inode(&set, e.inode, e.dev, e.tgid) != NULL, "lsm");
}

static void test_create_and_stat_trip(void)
{
	char dir[] = "/tmp/eg-canary-test-XXXXXX";
	struct canary_set set;
	struct canary *hit;
	int fd;

	if (!mkdtemp(dir)) {
		CHECK(0, "mkdtemp");
		return;
	}
	canary_set_init(&set);
	CHECK_EQ_U(canary_add_dir(&set, dir, 1), 0);
	CHECK_EQ_U(set.n, 1);
	CHECK(canary_name_is_ours(set.items[0].path), "created name");
	CHECK(set.items[0].ino != 0, "inode recorded");

	hit = canary_poll_path(&set);
	CHECK(hit == NULL, "untouched canary should not trip");

	fd = open(set.items[0].path, O_WRONLY);
	if (fd >= 0) {
		(void)write(fd, "x", 1);
		close(fd);
	}
	hit = canary_poll_path(&set);
	CHECK(hit != NULL, "size/mtime or inotify after write");

	canary_teardown(&set);
	rmdir(dir);
}

int main(void)
{
	test_name_mark();
	test_inode_match();
	test_create_and_stat_trip();
	return check_finish("test_canary");
}
