/* SPDX-License-Identifier: Dual BSD/GPL
 *
 * Canary name + inode matching. Creates files under /tmp; no BPF.
 */

#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/sysmacros.h>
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
	CHECK(canary_name_is_ours("/home/rob/Invoice-deadbeef.pdf"), "invoice decoy");
	CHECK(canary_name_is_ours("Meeting-notes-0123456789abcdef.docx"),
	      "notes decoy");
	CHECK(canary_name_is_ours("IMG_aabbccdd.jpg"), "image decoy");
	CHECK(!canary_name_is_ours("/home/rob/Invoice-2024.pdf"),
	      "non-hex invoice is not a decoy");
	CHECK(!canary_name_is_ours("vacation.jpg"), "short image name");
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

	hit = canary_match_inode(&set, 4242, 0x1234, 99, NULL);
	CHECK(hit == &set.items[0], "inode+dev");
	CHECK_EQ_U(hit->last_tgid, 99);

	CHECK(canary_match_inode(&set, 4242, 0, 0, NULL) == &set.items[0],
	      "dev 0 on event still matches");
	CHECK_EQ_U(set.items[0].last_tgid, 99); /* tgid 0 must not clear or replace */
	CHECK(canary_match_inode(&set, 1, 0x1234, 0, NULL) == NULL, "wrong ino");
	CHECK(canary_match_inode(&set, 4242, 0x9999, 0, NULL) == NULL, "wrong dev");
	CHECK(canary_match_inode(&set, 4242, 0x9999, 0,
				 ".eg-canary-test-DO-NOT-TOUCH.egcanary") ==
		      &set.items[0],
	      "basename covers a dev mismatch");

	memset(&e, 0, sizeof(e));
	e.inode = 4242;
	e.dev = 0x1234;
	e.tgid = 7;
	CHECK(canary_match_inode(&set, e.inode, e.dev, e.tgid, NULL) != NULL, "lsm");
	CHECK_EQ_U(canary_kdev(makedev(8, 1)), (8u << 20) | 1u);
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
	set.skip_tgid = (__u32)getpid();
	CHECK_EQ_U(canary_add_dir(&set, dir, 1), 0);
	CHECK_EQ_U(set.n, 1);
	CHECK(canary_name_is_ours(set.items[0].path), "created name");
	CHECK(set.items[0].ino != 0, "inode recorded");
	CHECK_EQ_U(canary_arm(&set), 0);

	hit = canary_poll_path(&set);
	CHECK(hit == NULL, "creation by the daemon tgid must not trip");
	CHECK(canary_pid_is_self(&set, (__u32)getpid()), "skip_tgid is self");
	set.skip_tgid = 0;

	fd = open(set.items[0].path, O_RDONLY);
	if (fd >= 0) {
		unsigned char mag[4];
		struct stat st, dir_st;
		ssize_t n = read(fd, mag, sizeof(mag));

		close(fd);
		CHECK(n == 4, "header bytes");
		CHECK((mag[0] == '%' && mag[1] == 'P') ||
			      (mag[0] == 0xff && mag[1] == 0xd8) ||
			      (mag[0] == 'P' && mag[1] == 'K'),
		      "pdf, jpeg, or zip header");
		if (stat(set.items[0].path, &st) == 0 && stat(dir, &dir_st) == 0) {
			CHECK_EQ_U(st.st_uid, dir_st.st_uid);
			CHECK_EQ_U(st.st_mode & 0777, 0644);
		}
	}
	fd = open(set.items[0].path, O_WRONLY | O_APPEND);
	if (fd >= 0) {
		(void)write(fd, "x", 1);
		close(fd);
	}
	hit = canary_poll_path(&set);
	CHECK(hit != NULL, "size/mtime or inotify after write");
	if (set.fan_fd >= 0 && hit)
		CHECK_EQ_U(hit->last_tgid, (__u32)getpid());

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
