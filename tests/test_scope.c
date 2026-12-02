/* SPDX-License-Identifier: Dual BSD/GPL */

#include <string.h>

#include "scope_parse.h"
#include "check.h"

static struct eg_walk walk_of(const char *path)
{
	struct eg_walk w;

	CHECK_EQ_U(eg_walk_from_path(path, &w), 0);
	return w;
}

static void test_prefix_and_canary(void)
{
	struct scope_set s;
	struct eg_walk home, tmp, tmp2, canary, etc;

	scope_set_init(&s);
	CHECK_EQ_U(scope_add_path(&s, EG_PATH_WATCH, "/home"), 0);
	CHECK_EQ_U(scope_add_path(&s, EG_PATH_IGNORE, "/tmp"), 0);
	CHECK_EQ_U(scope_add_path(&s, EG_PATH_CANARY, "/tmp/canaries"), 0);

	home = walk_of("/home/rob/notes.pdf");
	tmp = walk_of("/tmp/eg-high");
	tmp2 = walk_of("/tmp2/file");
	canary = walk_of("/tmp/canaries/a.egcanary");
	etc = walk_of("/etc/passwd");

	CHECK(scope_path_keep(&s, &home), "watched home stays");
	CHECK(!scope_path_keep(&s, &tmp), "ignored /tmp drops");
	CHECK(!scope_path_keep(&s, &tmp2), "watch list drops paths outside /home");
	CHECK(scope_path_keep(&s, &canary), "canary under ignored parent stays");
	CHECK(!scope_path_keep(&s, &etc), "watch list drops other roots");
	memset(&home, 0, sizeof(home));
	CHECK(scope_path_keep(&s, &home), "unresolved path fails open");
	CHECK(scope_path_keep(&s, NULL), "missing walk fails open");
}

static void test_ignore_only_keeps_rest(void)
{
	struct scope_set s;
	struct eg_walk home;

	struct eg_walk log, tmp, tmp2;

	scope_set_init(&s);
	CHECK_EQ_U(scope_add_path(&s, EG_PATH_IGNORE, "/var/log"), 0);
	CHECK_EQ_U(scope_add_path(&s, EG_PATH_IGNORE, "/tmp"), 0);
	home = walk_of("/home/rob/a");
	log = walk_of("/var/log/syslog");
	tmp = walk_of("/tmp/x");
	tmp2 = walk_of("/tmp2/file");
	CHECK(scope_path_keep(&s, &home), "ignore-only config keeps other paths");
	CHECK(!scope_path_keep(&s, &log), "log dir dropped");
	CHECK(!scope_path_keep(&s, &tmp), "/tmp dropped");
	CHECK(scope_path_keep(&s, &tmp2), "/tmp is not a prefix of /tmp2");
}

static void test_proc(void)
{
	struct scope_set s;
	struct eg_walk exe;

	scope_set_init(&s);
	CHECK_EQ_U(scope_add_comm(&s, EG_PROC_NOFREEZE, "firefox"), 0);
	CHECK_EQ_U(scope_add_comm(&s, EG_PROC_IGNORE, "updatedb"), 0);
	CHECK_EQ_U(scope_add_exe(&s, EG_PROC_IGNORE, "/usr/bin/rsync"), 0);
	CHECK_EQ_U(scope_add_cgroup_id(&s, EG_PROC_NOFREEZE, 42), 0);

	CHECK_EQ_U(scope_proc_kind(&s, "firefox", NULL, 0, 0, 0), EG_PROC_NOFREEZE);
	CHECK_EQ_U(scope_proc_kind(&s, "updatedb", NULL, 0, 0, 0), EG_PROC_IGNORE);
	CHECK_EQ_U(scope_proc_kind(&s, "dd", NULL, 0, 0, 0), EG_PROC_TRACK);
	exe = walk_of("/usr/bin/rsync");
	CHECK_EQ_U(scope_proc_kind(&s, "rsync", &exe, 1, 0, 0), EG_PROC_IGNORE);
	CHECK_EQ_U(scope_proc_kind(&s, "bash", NULL, 0, 42, 1), EG_PROC_NOFREEZE);
	/* ignore wins when both could match */
	CHECK_EQ_U(scope_proc_kind(&s, "updatedb", NULL, 0, 42, 1), EG_PROC_IGNORE);
	CHECK(scope_ignore_is_comm_only(&s, "updatedb", NULL, 0, 0, 0),
	      "comm-only ignore");
	CHECK(!scope_ignore_is_comm_only(&s, "rsync", &exe, 1, 0, 0),
	      "exe ignore is not comm-only");
	CHECK(scope_nofreeze_applies(&s, "firefox", NULL, 0, 0, 0), "firefox nofreeze");
	CHECK(scope_nofreeze_applies(&s, "updatedb", NULL, 0, 42, 1),
	      "nofreeze still visible beside ignore");
}

static void test_workstation_and_config(void)
{
	struct scope_set s;
	struct eg_walk home, tmp, cache, canary, srv;
	const char *cfg =
		"# comment\n"
		"watch /srv/data\n"
		"allow-comm rsync nofreeze\n"
		"allow-exe /usr/bin/cp ignore\n";

	scope_set_init(&s);
	CHECK_EQ_U(scope_apply_workstation(&s), 0);
	home = walk_of("/home/rob/doc");
	tmp = walk_of("/tmp/x");
	cache = walk_of("/var/cache/apt");
	CHECK(scope_path_keep(&s, &home), "preset watches home");
	CHECK(!scope_path_keep(&s, &tmp), "preset ignores /tmp");
	CHECK(!scope_path_keep(&s, &cache), "preset ignores cache");
	CHECK_EQ_U(scope_add_path(&s, EG_PATH_CANARY, "/tmp/canaries"), 0);
	canary = walk_of("/tmp/canaries/decoy");
	CHECK(scope_path_keep(&s, &canary),
	      "canary forced on under preset ignore");
	CHECK_EQ_U(scope_proc_kind(&s, "firefox", NULL, 0, 0, 0), EG_PROC_NOFREEZE);
	CHECK_EQ_U(scope_proc_kind(&s, "updatedb", NULL, 0, 0, 0), EG_PROC_IGNORE);
	CHECK_EQ_U(scope_proc_kind(&s, "bash", NULL, 0, 0, 0), EG_PROC_TRACK);

	CHECK_EQ_U(scope_parse_buffer(&s, cfg), 0);
	srv = walk_of("/srv/data/a");
	CHECK(scope_path_keep(&s, &srv), "config watch applies");
	CHECK_EQ_U(scope_proc_kind(&s, "rsync", NULL, 0, 0, 0), EG_PROC_NOFREEZE);
}

static void test_rejects(void)
{
	struct scope_set s;

	scope_set_init(&s);
	CHECK(scope_add_path(&s, EG_PATH_IGNORE, "relative") != 0, "relative path");
	CHECK(scope_add_path(&s, EG_PATH_IGNORE, "/") != 0, "root alone");
	CHECK(scope_add_comm(&s, EG_PROC_IGNORE, "this-name-is-too-long") != 0,
	      "comm longer than 15");
}

int main(void)
{
	test_prefix_and_canary();
	test_ignore_only_keeps_rest();
	test_proc();
	test_workstation_and_config();
	test_rejects();
	return check_finish("test_scope");
}
