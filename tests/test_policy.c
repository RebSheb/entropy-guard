/* SPDX-License-Identifier: Dual BSD/GPL */

#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#include "policy.h"
#include "scope_parse.h"
#include "check.h"

static const char *sample_yaml =
	"# observe-only host policy\n"
	"- name: documents-rewrite\n"
	"  hook: lsm.file_permission\n"
	"  selector:\n"
	"    path: /home/rob/Documents\n"
	"    binary: /usr/bin/unknown-writer\n"
	"  action: score\n"
	"\n"
	"- name: postgres-data\n"
	"  hook: write\n"
	"  selector:\n"
	"    path: /var/lib/postgresql\n"
	"    binary: /usr/lib/postgresql/16/bin/postgres\n"
	"  action: ignore\n"
	"\n"
	"- name: container-scratch\n"
	"  hook: any\n"
	"  selector:\n"
	"    container: abcdef0123456789\n"
	"    uid: 1000\n"
	"  action: nofreeze\n";

static void test_parse_and_first_match(void)
{
	struct policy_set p;
	struct policy_event ev;
	struct policy_match m;

	policy_set_init(&p);
	CHECK_EQ_U(policy_parse_buffer(&p, sample_yaml), 0);
	CHECK_EQ_U(p.nrules, 3);
	{
		struct policy_set filep;

		policy_set_init(&filep);
		CHECK_EQ_U(policy_parse_file(&filep, "examples/policy.yaml"), 0);
		CHECK(filep.nrules >= 2, "examples/policy.yaml loads");
	}
	CHECK(strcmp(p.rules[0].name, "documents-rewrite") == 0, "first name");
	CHECK_EQ_U(p.rules[0].hook, EG_HOOK_REWRITE);
	CHECK_EQ_U(p.rules[0].action, EG_ACT_SCORE);
	CHECK(p.rules[0].has_path && p.rules[0].has_binary, "AND selectors");
	CHECK_EQ_U(p.rules[1].action, EG_ACT_IGNORE);
	CHECK_EQ_U(p.rules[2].uid, 1000);
	CHECK(p.rules[2].has_container && p.rules[2].has_uid, "container+uid");

	memset(&ev, 0, sizeof(ev));
	ev.hook = EG_HOOK_REWRITE;
	ev.path = "/home/rob/Documents/notes.pdf";
	ev.binary = "/usr/bin/unknown-writer";
	CHECK_EQ_U(policy_match(&p, &ev, 0, 0, &m), 1);
	CHECK(m.matched && strcmp(m.name, "documents-rewrite") == 0,
	      "first matching selector wins");
	CHECK_EQ_U(m.effective, EG_ACT_SCORE);

	ev.binary = "/usr/bin/other";
	CHECK_EQ_U(policy_match(&p, &ev, 0, 0, &m), 0);
	CHECK(!m.matched, "AND requires both path and binary");
	CHECK_EQ_U(m.effective, EG_ACT_SCORE);

	ev.hook = EG_HOOK_WRITE;
	ev.path = "/var/lib/postgresql/16/main/base";
	ev.binary = "/usr/lib/postgresql/16/bin/postgres";
	CHECK_EQ_U(policy_match(&p, &ev, 0, 0, &m), 1);
	CHECK_EQ_U(m.action, EG_ACT_IGNORE);

	ev.path = "/var/lib/postgresql2/x";
	CHECK_EQ_U(policy_match(&p, &ev, 0, 0, &m), 0);
	CHECK(!m.matched, "/var/lib/postgresql is not a prefix of postgresql2");
}

static void test_inode_prefix_and_nofreeze(void)
{
	struct policy_set p;
	struct policy_event ev;
	struct policy_match m;
	struct eg_ino_key anc[3];
	const char *yaml =
		"- name: home-score\n"
		"  hook: write\n"
		"  selector:\n"
		"    path: /home\n"
		"  action: score\n";

	policy_set_init(&p);
	CHECK_EQ_U(policy_parse_buffer(&p, yaml), 0);
	p.rules[0].inos[0].dev = 7;
	p.rules[0].inos[0].ino = 42;
	p.rules[0].nino = 1;

	memset(anc, 0, sizeof(anc));
	anc[0].dev = 7;
	anc[0].ino = 99;
	anc[1].dev = 7;
	anc[1].ino = 42;
	anc[2].dev = 7;
	anc[2].ino = 1;

	memset(&ev, 0, sizeof(ev));
	ev.hook = EG_HOOK_WRITE;
	ev.anc = anc;
	ev.nanc = 3;
	CHECK_EQ_U(policy_match(&p, &ev, 0, 0, &m), 1);
	CHECK(strcmp(m.name, "home-score") == 0, "ancestor host inode matches");

	anc[1].ino = 43;
	CHECK_EQ_U(policy_match(&p, &ev, 0, 0, &m), 0);

	policy_set_init(&p);
	CHECK_EQ_U(policy_parse_buffer(&p, sample_yaml), 0);
	memset(&ev, 0, sizeof(ev));
	ev.hook = EG_HOOK_UNLINK;
	ev.have_uid = 1;
	ev.uid = 1000;
	ev.container_id = "abcdef0123456789";
	CHECK_EQ_U(policy_match(&p, &ev, 0, 0, &m), 1);
	CHECK_EQ_U(m.effective, EG_ACT_NOFREEZE);
	ev.uid = 0;
	CHECK_EQ_U(policy_match(&p, &ev, 0, 0, &m), 0);
}

static void test_inert_deny_freeze(void)
{
	struct policy_set p;
	struct policy_event ev;
	struct policy_match m;
	const char *yaml =
		"- name: scoped-deny\n"
		"  hook: lsm.file_permission\n"
		"  selector:\n"
		"    binary: /usr/bin/bad\n"
		"  action: deny\n"
		"- name: scoped-freeze\n"
		"  hook: canary\n"
		"  selector:\n"
		"    uid: 1000\n"
		"  action: freeze\n";

	policy_set_init(&p);
	CHECK_EQ_U(policy_parse_buffer(&p, yaml), 0);

	memset(&ev, 0, sizeof(ev));
	ev.hook = EG_HOOK_REWRITE;
	ev.binary = "/usr/bin/bad";
	CHECK_EQ_U(policy_match(&p, &ev, 0, 0, &m), 1);
	CHECK_EQ_U(m.action, EG_ACT_DENY);
	CHECK_EQ_U(m.effective, EG_ACT_SCORE);
	CHECK(m.inert, "deny stays inert without deny flags");

	CHECK_EQ_U(policy_match(&p, &ev, 0, 1, &m), 1);
	CHECK_EQ_U(m.effective, EG_ACT_DENY);
	CHECK(!m.inert, "deny is live when a deny flag is set");

	ev.hook = EG_HOOK_CANARY;
	ev.binary = NULL;
	ev.have_uid = 1;
	ev.uid = 1000;
	CHECK_EQ_U(policy_match(&p, &ev, 0, 0, &m), 1);
	CHECK_EQ_U(m.action, EG_ACT_FREEZE);
	CHECK(m.inert, "freeze stays inert without --freeze");
	CHECK_EQ_U(policy_match(&p, &ev, 1, 0, &m), 1);
	CHECK_EQ_U(m.effective, EG_ACT_FREEZE);
}

static void test_rejects(void)
{
	struct policy_set p;
	const char *blanket =
		"- name: everyone\n"
		"  hook: write\n"
		"  action: deny\n";
	const char *k8s =
		"- name: pod-rule\n"
		"  hook: write\n"
		"  selector:\n"
		"    namespace: default\n"
		"  action: log\n";
	const char *nohook =
		"- name: missing\n"
		"  action: log\n";
	const char *rel =
		"- name: relative\n"
		"  hook: write\n"
		"  selector:\n"
		"    path: home/rob\n"
		"  action: ignore\n";
	const char *ignore_all =
		"- name: drop-everything\n"
		"  hook: write\n"
		"  action: ignore\n";
	const char *deny_root =
		"- name: deny-root\n"
		"  hook: write\n"
		"  selector:\n"
		"    path: /\n"
		"  action: deny\n";
	const char *dotdot =
		"- name: escape\n"
		"  hook: write\n"
		"  selector:\n"
		"    path: /home/../etc\n"
		"  action: score\n";
	const char *erange =
		"- name: huge-cgroup\n"
		"  hook: write\n"
		"  selector:\n"
		"    cgroup: 999999999999999999999999\n"
		"  action: score\n";
	const char *uid_erange =
		"- name: huge-uid\n"
		"  hook: write\n"
		"  selector:\n"
		"    uid: 999999999999999999999999\n"
		"  action: score\n";
	const char *ignore_root =
		"- name: ignore-root\n"
		"  hook: write\n"
		"  selector:\n"
		"    path: /\n"
		"  action: ignore\n";
	const char *freeze_root =
		"- name: freeze-root\n"
		"  hook: write\n"
		"  selector:\n"
		"    path: /\n"
		"  action: freeze\n";

	policy_set_init(&p);
	CHECK(policy_parse_buffer(&p, blanket) != 0, "blanket deny refused");
	policy_set_init(&p);
	CHECK(policy_parse_buffer(&p, k8s) != 0, "kubernetes selectors refused");
	policy_set_init(&p);
	CHECK(policy_parse_buffer(&p, nohook) != 0, "hook is required");
	policy_set_init(&p);
	CHECK(policy_parse_buffer(&p, rel) != 0, "relative path refused");
	policy_set_init(&p);
	CHECK(policy_parse_buffer(&p, ignore_all) != 0,
	      "selector-less ignore refused");
	policy_set_init(&p);
	CHECK(policy_parse_buffer(&p, deny_root) != 0, "path:/ deny refused");
	policy_set_init(&p);
	CHECK(policy_parse_buffer(&p, dotdot) != 0, "dot-dot path refused");
	policy_set_init(&p);
	CHECK(policy_parse_buffer(&p, erange) != 0, "cgroup id ERANGE refused");
	policy_set_init(&p);
	CHECK(policy_parse_buffer(&p, uid_erange) != 0, "uid ERANGE refused");
	policy_set_init(&p);
	CHECK(policy_parse_buffer(&p, ignore_root) != 0, "path:/ ignore refused");
	policy_set_init(&p);
	CHECK(policy_parse_buffer(&p, freeze_root) != 0, "path:/ freeze refused");
	policy_set_init(&p);
	CHECK(policy_parse_buffer(&p, "# comments only\n") != 0,
	      "zero rules is an error");
}

static void test_no_policy_and_log(void)
{
	struct policy_set p;
	struct policy_event ev;
	struct policy_match m;
	char list[1024];

	policy_set_init(&p);
	memset(&ev, 0, sizeof(ev));
	ev.hook = EG_HOOK_WRITE;
	CHECK_EQ_U(policy_match(&p, &ev, 0, 0, &m), 0);
	CHECK(!m.matched, "no policy file keeps today's behaviour");
	CHECK_EQ_U(m.effective, EG_ACT_SCORE);

	CHECK_EQ_U(policy_parse_buffer(&p, sample_yaml), 0);
	CHECK(policy_list(&p, list, sizeof(list)) == 3, "list names every rule");
	CHECK(strstr(list, "documents-rewrite") != NULL, "list includes name");
	CHECK(policy_list(&p, list, 8) == -ENOSPC, "short list buffer overflows");
}

static void test_normalize_and_cgroup(void)
{
	struct policy_set p;
	struct policy_event ev;
	struct policy_match m;
	char norm[64];
	const char *yaml =
		"- name: slice\n"
		"  hook: write\n"
		"  selector:\n"
		"    cgroup: user.slice\n"
		"    path: /home//rob/Documents/\n"
		"  action: score\n";

	CHECK_EQ_U(policy_normalize_path(norm, sizeof(norm),
					 "/home//rob/Documents/"),
		   0);
	CHECK(strcmp(norm, "/home/rob/Documents") == 0, "collapse and strip");
	CHECK(policy_normalize_path(norm, sizeof(norm), "/home/./x") != 0,
	      "dot component refused");

	policy_set_init(&p);
	CHECK_EQ_U(policy_parse_buffer(&p, yaml), 0);
	CHECK(strcmp(p.rules[0].path, "/home/rob/Documents") == 0,
	      "parsed path is normalized");

	memset(&ev, 0, sizeof(ev));
	ev.hook = EG_HOOK_WRITE;
	ev.path = "/home/rob/Documents/a";
	ev.cgroup_path = "/user.slice/user-1000.slice";
	CHECK_EQ_U(policy_match(&p, &ev, 0, 0, &m), 1);

	ev.cgroup_path = "/user.slice2/foo";
	CHECK_EQ_U(policy_match(&p, &ev, 0, 0, &m), 0);
	CHECK(!m.matched, "cgroup match is whole-component, not strstr");

	ev.cgroup_path = "/user.slice/user-1000.slice";
	ev.have_unique = 1;
	ev.unique_inodes = 2;
	CHECK_EQ_U(policy_match(&p, &ev, 0, 0, &m), 1);
	CHECK_EQ_U(m.action, EG_ACT_SCORE);
	CHECK(m.matched, "mixed window still applies path score");
}

static void test_mixed_inode_ignore_vs_deny(void)
{
	struct policy_set p;
	struct policy_event ev;
	struct policy_match m;
	const char *yaml =
		"- name: drop-docs\n"
		"  hook: write\n"
		"  selector:\n"
		"    path: /home/rob/Documents\n"
		"  action: ignore\n"
		"- name: deny-docs\n"
		"  hook: write\n"
		"  selector:\n"
		"    path: /home/rob/Documents\n"
		"  action: deny\n"
		"- name: quiet-data\n"
		"  hook: write\n"
		"  selector:\n"
		"    path: /var/lib/data\n"
		"  action: nofreeze\n"
		"- name: note-data\n"
		"  hook: write\n"
		"  selector:\n"
		"    path: /var/lib/data\n"
		"  action: log\n";

	policy_set_init(&p);
	CHECK_EQ_U(policy_parse_buffer(&p, yaml), 0);

	memset(&ev, 0, sizeof(ev));
	ev.hook = EG_HOOK_WRITE;
	ev.path = "/home/rob/Documents/a";
	ev.have_unique = 1;
	ev.unique_inodes = 1;
	CHECK_EQ_U(policy_match(&p, &ev, 0, 1, &m), 1);
	CHECK_EQ_U(m.action, EG_ACT_IGNORE);
	CHECK(strcmp(m.name, "drop-docs") == 0, "one inode still ignores");

	ev.unique_inodes = 2;
	CHECK_EQ_U(policy_match(&p, &ev, 0, 1, &m), 1);
	CHECK_EQ_U(m.action, EG_ACT_DENY);
	CHECK_EQ_U(m.effective, EG_ACT_DENY);
	CHECK(strcmp(m.name, "deny-docs") == 0,
	      "mixed window skips ignore and still applies deny");

	ev.unique_inodes = 1;
	ev.unique_capped = 1;
	CHECK_EQ_U(policy_match(&p, &ev, 0, 1, &m), 1);
	CHECK_EQ_U(m.action, EG_ACT_DENY);
	CHECK(strcmp(m.name, "deny-docs") == 0,
	      "capped unique map skips ignore and still applies deny");

	ev.path = "/var/lib/data/x";
	ev.unique_inodes = 3;
	ev.unique_capped = 0;
	CHECK_EQ_U(policy_match(&p, &ev, 0, 0, &m), 1);
	CHECK_EQ_U(m.action, EG_ACT_LOG);
	CHECK(strcmp(m.name, "note-data") == 0,
	      "mixed window skips nofreeze and still applies log");
}

static int write_temp(char *path, size_t path_sz, const char *data, size_t n)
{
	int fd;

	snprintf(path, path_sz, "/tmp/eg-policy-XXXXXX");
	fd = mkstemp(path);
	if (fd < 0)
		return -1;
	if (n && write(fd, data, n) != (ssize_t)n) {
		close(fd);
		unlink(path);
		return -1;
	}
	close(fd);
	return 0;
}

static void test_file_load(void)
{
	struct policy_set p;
	char path[64];
	char linkpath[80];
	const char *ok =
		"- name: one\n"
		"  hook: write\n"
		"  selector:\n"
		"    uid: 1\n"
		"  action: log\n";
	char nulbuf[128];
	size_t nuln;

	CHECK_EQ_U(write_temp(path, sizeof(path), ok, strlen(ok)), 0);
	policy_set_init(&p);
	CHECK_EQ_U(policy_parse_file(&p, path), 0);
	CHECK_EQ_U(p.nrules, 1);
	unlink(path);

	CHECK_EQ_U(write_temp(path, sizeof(path), "# none\n", 7), 0);
	policy_set_init(&p);
	CHECK(policy_parse_file(&p, path) != 0, "empty policy file refused");
	unlink(path);

	nuln = strlen(ok);
	memcpy(nulbuf, ok, nuln);
	nulbuf[nuln] = '\0';
	nulbuf[nuln + 1] = 'x';
	CHECK_EQ_U(write_temp(path, sizeof(path), nulbuf, nuln + 2), 0);
	policy_set_init(&p);
	CHECK(policy_parse_file(&p, path) != 0, "NUL in policy file refused");
	unlink(path);

	policy_set_init(&p);
	CHECK(policy_parse_file(&p, "/tmp") != 0, "directory is not a policy file");

	CHECK_EQ_U(write_temp(path, sizeof(path), ok, strlen(ok)), 0);
	snprintf(linkpath, sizeof(linkpath), "%s.link", path);
	unlink(linkpath);
	CHECK_EQ_U(symlink(path, linkpath), 0);
	policy_set_init(&p);
	CHECK(policy_parse_file(&p, linkpath) != 0, "symlink policy file refused");
	unlink(linkpath);
	unlink(path);

	{
		char *big = malloc(EG_POLICY_FILE_MAX + 2);

		CHECK(big != NULL, "oversize buffer");
		if (big) {
			memset(big, 'x', EG_POLICY_FILE_MAX + 1);
			big[EG_POLICY_FILE_MAX + 1] = '\0';
			CHECK_EQ_U(write_temp(path, sizeof(path), big,
					      EG_POLICY_FILE_MAX + 1),
				   0);
			policy_set_init(&p);
			CHECK(policy_parse_file(&p, path) != 0,
			      "policy file over 1 MiB refused");
			unlink(path);
			free(big);
		}
	}
}

static void test_bind_tmp_inode(void)
{
	struct policy_set p;
	struct policy_event ev;
	struct policy_match m;
	struct eg_ino_key anc[EG_POLICY_ANC];
	__u32 nanc = 0;
	char yaml[512];
	char cwd[256];
	int nw;

	if (!getcwd(cwd, sizeof(cwd)))
		return;
	nw = snprintf(yaml, sizeof(yaml),
		      "- name: cwd-ignore\n"
		      "  hook: canary\n"
		      "  selector:\n"
		      "    path: %s\n"
		      "  action: ignore\n",
		      cwd);
	CHECK(nw > 0 && (size_t)nw < sizeof(yaml), "cwd policy fits");
	policy_set_init(&p);
	CHECK_EQ_U(policy_parse_buffer(&p, yaml), 0);
	CHECK(policy_bind_inos(&p) >= 1, "cwd path binds a host inode");
	CHECK_EQ_U(policy_ancestors_from_path(cwd, anc, &nanc, EG_POLICY_ANC), 0);
	CHECK(nanc >= 1, "ancestor walk records the path inode");

	memset(&ev, 0, sizeof(ev));
	ev.hook = EG_HOOK_CANARY;
	ev.anc = anc;
	ev.nanc = nanc;
	CHECK_EQ_U(policy_match(&p, &ev, 0, 0, &m), 1);
	CHECK_EQ_U(m.action, EG_ACT_IGNORE);
}

static void test_overlong_fd_path(void)
{
	char base[] = "/tmp/eg-longfd-XXXXXX";
	char comp[181];
	char d1[256];
	char d2[512];
	char d3[768];
	char file[800];
	char shortp[64];
	char out[EG_POLICY_PATH];
	int fd = -1;
	int sfd = -1;
	struct stat st;

	memset(comp, 'p', 180);
	comp[180] = '\0';
	if (!mkdtemp(base)) {
		CHECK(0, "long-path temp dir");
		return;
	}
	snprintf(d1, sizeof(d1), "%s/%s", base, comp);
	snprintf(d2, sizeof(d2), "%s/%s", d1, comp);
	snprintf(d3, sizeof(d3), "%s/%s", d2, comp);
	snprintf(file, sizeof(file), "%s/file", d3);
	CHECK(strlen(file) > 511, "fixture path is longer than 511");
	CHECK_EQ_U(mkdir(d1, 0700), 0);
	CHECK_EQ_U(mkdir(d2, 0700), 0);
	CHECK_EQ_U(mkdir(d3, 0700), 0);
	fd = open(file, O_CREAT | O_RDWR | O_CLOEXEC, 0600);
	CHECK(fd >= 0, "open overlong path");
	if (fd >= 0 && fstat(fd, &st) == 0) {
		out[0] = 'x';
		CHECK(policy_resolve_fd_path((__u32)getpid(), st.st_ino, 0, out,
					     sizeof(out)) != 0,
		      "overlong fd path is unknown");
		CHECK(out[0] == '\0', "truncated path is not returned");
	}
	snprintf(shortp, sizeof(shortp), "%s/s", base);
	sfd = open(shortp, O_CREAT | O_RDWR | O_CLOEXEC, 0600);
	CHECK(sfd >= 0, "open short path");
	if (sfd >= 0 && fstat(sfd, &st) == 0) {
		CHECK_EQ_U(policy_resolve_fd_path((__u32)getpid(), st.st_ino, 0,
						  out, sizeof(out)),
			   0);
		CHECK(strcmp(out, shortp) == 0, "short fd path resolves");
	}
	if (fd >= 0)
		close(fd);
	if (sfd >= 0)
		close(sfd);
	unlink(file);
	unlink(shortp);
	rmdir(d3);
	rmdir(d2);
	rmdir(d1);
	rmdir(base);
}

int main(void)
{
	test_parse_and_first_match();
	test_inode_prefix_and_nofreeze();
	test_inert_deny_freeze();
	test_rejects();
	test_no_policy_and_log();
	test_normalize_and_cgroup();
	test_mixed_inode_ignore_vs_deny();
	test_file_load();
	test_bind_tmp_inode();
	test_overlong_fd_path();
	return check_finish("test_policy");
}
