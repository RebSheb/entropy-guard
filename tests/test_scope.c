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
	CHECK_EQ_U(scope_add_exe(&s, EG_PROC_IGNORE, "/etc/update-motd.d/"), 0);
	CHECK_EQ_U(scope_add_cgroup_id(&s, EG_PROC_NOFREEZE, 42), 0);

	CHECK_EQ_U(scope_proc_kind(&s, "firefox", NULL, 0, 0, 0), EG_PROC_NOFREEZE);
	CHECK_EQ_U(scope_proc_kind(&s, "updatedb", NULL, 0, 0, 0), EG_PROC_IGNORE);
	CHECK_EQ_U(scope_proc_kind(&s, "dd", NULL, 0, 0, 0), EG_PROC_TRACK);
	exe = walk_of("/usr/bin/rsync");
	CHECK_EQ_U(scope_proc_kind(&s, "rsync", &exe, 1, 0, 0), EG_PROC_IGNORE);
	exe = walk_of("/etc/update-motd.d/00-header");
	CHECK_EQ_U(scope_proc_kind(&s, "00-header", &exe, 1, 0, 0), EG_PROC_IGNORE);
	exe = walk_of("/usr/bin/true");
	CHECK_EQ_U(scope_proc_kind(&s, "true", &exe, 1, 0, 0), EG_PROC_TRACK);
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
	CHECK_EQ_U(scope_proc_kind(&s, "00-header", NULL, 0, 0, 0), EG_PROC_IGNORE);
	CHECK_EQ_U(scope_proc_kind(&s, "storage-driver", NULL, 0, 0, 0),
		   EG_PROC_IGNORE);
	CHECK_EQ_U(scope_proc_kind(&s, "bash", NULL, 0, 0, 0), EG_PROC_TRACK);
	{
		struct eg_walk podman = walk_of("/usr/bin/podman");
		struct eg_walk motd = walk_of("/etc/update-motd.d/90-updates");
		struct eg_walk motd_dir;

		CHECK_EQ_U(scope_proc_kind(&s, "podman", &podman, 1, 0, 0),
			   EG_PROC_IGNORE);
		CHECK_EQ_U(scope_proc_kind(&s, "90-updates", &motd, 1, 0, 0),
			   EG_PROC_IGNORE);
		motd_dir = walk_of("/etc/update-motd.d");
		CHECK(!scope_path_keep(&s, &motd_dir), "motd dir ignored");
	}

	{
		struct scope_set srvset;
		struct eg_walk srvpath;

		scope_set_init(&srvset);
		CHECK_EQ_U(scope_apply_server(&srvset), 0);
		CHECK_EQ_U(scope_proc_kind(&srvset, "firefox", NULL, 0, 0, 0),
			   EG_PROC_TRACK);
		CHECK_EQ_U(scope_proc_kind(&srvset, "00-header", NULL, 0, 0, 0),
			   EG_PROC_IGNORE);
		srvpath = walk_of("/srv/data/a");
		CHECK(!scope_path_keep(&srvset, &home),
		      "server does not watch /home");
		CHECK(scope_path_keep(&srvset, &srvpath), "server watches /srv");
	}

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

static void test_deep_and_inode(void)
{
	struct scope_set s;
	struct eg_ino_key anc[9];
	struct eg_ino_key miss[2];
	char upper[512];
	const char *mi =
		"21 12 0:33 / /var/lib/pg rw - overlay overlay rw,upperdir=/h/upper\\040dir\n";
	unsigned i;
	__u32 nwatch;

	scope_set_init(&s);
	CHECK_EQ_U(scope_add_path(&s, EG_PATH_WATCH,
				  "/h/u/.local/share/containers/storage/volumes/v/_data"),
		   0);
	CHECK_EQ_U(s.ndeep, 1);
	CHECK_EQ_U(s.cfg.npath, 0);
	CHECK_EQ_U(s.cfg.nwatch, 0);

	scope_set_init(&s);
	CHECK_EQ_U(scope_add_ino(&s, EG_PATH_WATCH, 1, 9), 0);
	nwatch = s.cfg.nwatch_ino;
	for (i = 0; i < 9; i++) {
		memset(&anc[i], 0, sizeof(anc[i]));
		anc[i].dev = 1;
		anc[i].ino = i + 1;
	}
	CHECK(scope_ino_keep(&s, anc, 9, 1), "watch at the 9th ancestor matches");
	CHECK(scope_ino_keep(&s, anc, 8, 0), "unfinished walk fails open");
	memset(miss, 0, sizeof(miss));
	miss[0].dev = 1;
	miss[0].ino = 100;
	miss[1].dev = 1;
	miss[1].ino = 101;
	CHECK(!scope_ino_keep(&s, miss, 2, 1), "finished walk with watches drops a miss");
	CHECK(nwatch == 1, "one inode watch");
	CHECK(scope_ino_keep(&s, NULL, 0, 1), "empty ancestor list fails open");
	CHECK(scope_ino_keep(&s, miss, 2, 0),
	      "a mount root that is not the host root fails open");

	scope_set_init(&s);
	CHECK_EQ_U(scope_add_ino(&s, EG_PATH_IGNORE, 1, 2), 0);
	CHECK_EQ_U(scope_add_ino(&s, EG_PATH_WATCH, 1, 3), 0);
	memset(miss, 0, sizeof(miss));
	miss[0].dev = 1;
	miss[0].ino = 10;
	miss[1].dev = 1;
	miss[1].ino = 2;
	CHECK(!scope_ino_keep(&s, miss, 2, 1), "rename out of an ignore dir stays ignored");
	miss[1].ino = 3;
	CHECK(scope_ino_keep(&s, miss, 2, 1), "rename into a watch dir is kept");

	CHECK_EQ_U(eg_overlay_upper_for(mi, "/var/lib/pg/base/1", upper, sizeof(upper)),
		   0);
	CHECK(strcmp(upper, "/h/upper dir/base/1") == 0, "overlay upper plus relative path");
	{
		const char *tab =
			"21 12 0:33 / /var/lib/pg rw - overlay overlay rw,upperdir=/h/a\\011b\\054c\n";

		CHECK_EQ_U(eg_overlay_upper_for(tab, "/var/lib/pg", upper, sizeof(upper)),
			   0);
		CHECK(strcmp(upper, "/h/a\tb,c") == 0, "upperdir unescapes tab and comma");
	}
}

static void test_match_label(void)
{
	struct scope_set s;
	struct eg_walk exe;
	struct eg_match_desc d;

	scope_set_init(&s);
	CHECK_EQ_U(scope_add_comm(&s, EG_PROC_NOFREEZE, "firefox"), 0);
	CHECK_EQ_U(scope_add_comm(&s, EG_PROC_IGNORE, "firefox"), 0);
	CHECK_EQ_U(scope_add_exe(&s, EG_PROC_IGNORE, "/usr/bin/rsync"), 0);
	exe = walk_of("/usr/bin/firefox");
	CHECK_EQ_U(scope_match_desc(&s, "firefox", &exe, 1, 0, 0, &d), 0);
	CHECK(strcmp(d.via, "allow-comm") == 0, "comm via");
	CHECK(strcmp(d.name, "firefox") == 0, "comm name");
	CHECK(strcmp(d.action, "nofreeze") == 0, "nofreeze preferred over ignore");

	exe = walk_of("/usr/bin/rsync");
	CHECK_EQ_U(scope_match_desc(&s, "rsync", &exe, 1, 0, 0, &d), 0);
	CHECK(strcmp(d.via, "allow-exe") == 0, "exe via");
	CHECK(strcmp(d.name, "/usr/bin/rsync") == 0, "exe path");
	CHECK(strcmp(d.action, "ignore") == 0, "ignore action");

	CHECK_EQ_U(scope_add_cgroup_id(&s, EG_PROC_NOFREEZE, 42), 0);
	CHECK_EQ_U(scope_match_desc(&s, "other", NULL, 0, 42, 1, &d), 0);
	CHECK(strcmp(d.via, "allow-cgroup") == 0, "cgroup via");
	CHECK(strcmp(d.name, "42") == 0, "cgroup id");
	CHECK(strcmp(d.action, "nofreeze") == 0, "cgroup nofreeze wins");
	CHECK(scope_match_desc(&s, "other", NULL, 0, 0, 0, &d) != 0,
	      "no rule is not a match");
}

int main(void)
{
	test_prefix_and_canary();
	test_ignore_only_keeps_rest();
	test_proc();
	test_match_label();
	test_workstation_and_config();
	test_rejects();
	test_deep_and_inode();
	return check_finish("test_scope");
}
