/* SPDX-License-Identifier: MIT */

#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#include "policy.h"
#include "scope_parse.h"
#include "lsm_policy.h"
#include "check.h"

static const char *sample_yaml =
	"# observe-only host policy\n"
	"- name: documents-rewrite\n"
	"  hook: lsm.file_permission\n"
	"  selector:\n"
	"    path: /home/alice/Documents\n"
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
	ev.path = "/home/alice/Documents/notes.pdf";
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

static void test_tgid_and_inode_deny(void)
{
	struct policy_set p;
	struct policy_event ev;
	struct policy_match m;
	struct eg_ino_key anc[2];
	const char *yaml =
		"- name: one-tgid\n"
		"  hook: lsm.file_permission\n"
		"  selector:\n"
		"    tgid: 4242\n"
		"  action: deny\n"
		"- name: docs-deny\n"
		"  hook: lsm.inode_unlink\n"
		"  selector:\n"
		"    path: /home/alice/Documents\n"
		"  action: deny\n";
	const char *bad =
		"- name: zero-tgid\n"
		"  hook: write\n"
		"  selector:\n"
		"    tgid: 0\n"
		"  action: deny\n";

	policy_set_init(&p);
	CHECK(policy_parse_buffer(&p, bad) != 0, "tgid 0 refused");
	policy_set_init(&p);
	CHECK_EQ_U(policy_parse_buffer(&p, yaml), 0);
	CHECK(p.rules[0].has_tgid && p.rules[0].tgid == 4242, "tgid selector");
	CHECK(policy_has_action(&p, EG_ACT_DENY), "deny action present");

	memset(&ev, 0, sizeof(ev));
	ev.hook = EG_HOOK_REWRITE;
	ev.tgid = 4242;
	CHECK_EQ_U(policy_match(&p, &ev, 0, 0, &m), 1);
	CHECK(m.inert, "tgid deny stays inert without flags");
	CHECK_EQ_U(policy_match(&p, &ev, 0, 1, &m), 1);
	CHECK_EQ_U(m.effective, EG_ACT_DENY);
	ev.tgid = 7;
	CHECK_EQ_U(policy_match(&p, &ev, 0, 1, &m), 0);

	p.rules[1].inos[0].dev = 3;
	p.rules[1].inos[0].ino = 55;
	p.rules[1].nino = 1;
	memset(anc, 0, sizeof(anc));
	anc[0].dev = 3;
	anc[0].ino = 90;
	anc[1].dev = 3;
	anc[1].ino = 55;
	memset(&ev, 0, sizeof(ev));
	ev.hook = EG_HOOK_UNLINK;
	ev.path = "/tmp/hardlink-outside-docs";
	ev.anc = anc;
	ev.nanc = 2;
	CHECK_EQ_U(policy_match(&p, &ev, 0, 1, &m), 1);
	CHECK(strcmp(m.name, "docs-deny") == 0,
	      "deny matches host inode even when the path string is elsewhere");

	ev.anc = NULL;
	ev.nanc = 0;
	ev.path = "/home/alice/Documents/notes.pdf";
	CHECK_EQ_U(policy_match(&p, &ev, 0, 1, &m), 0);
	CHECK(!m.matched, "path string alone does not deny");
}

static void test_review_regressions(void)
{
	struct policy_set p;
	struct policy_event ev;
	struct policy_match m;
	const char *root_tgid =
		"- name: one-root-tgid\n"
		"  hook: write\n"
		"  selector:\n"
		"    path: /\n"
		"    tgid: 99\n"
		"  action: deny\n";
	const char *write_then_deny =
		"- name: postgres-data\n"
		"  hook: write\n"
		"  selector:\n"
		"    path: /var/lib/postgresql\n"
		"    binary: /usr/lib/postgresql/16/bin/postgres\n"
		"  action: ignore\n"
		"- name: docs-deny\n"
		"  hook: any\n"
		"  selector:\n"
		"    path: /home/alice/Documents\n"
		"  action: deny\n";
	const char *tgid_ignore =
		"- name: skip-canary\n"
		"  hook: canary\n"
		"  selector:\n"
		"    tgid: 77\n"
		"  action: ignore\n";

	policy_set_init(&p);
	CHECK_EQ_U(policy_parse_buffer(&p, root_tgid), 0);
	CHECK(p.rules[0].has_tgid && p.rules[0].has_path,
	      "path:/ + tgid deny is scoped, not blanket");

	policy_set_init(&p);
	CHECK_EQ_U(policy_parse_buffer(&p, write_then_deny), 0);
	memset(&ev, 0, sizeof(ev));
	ev.hook = EG_HOOK_REWRITE;
	ev.path = "/var/lib/postgresql/16/main/base";
	ev.binary = "/usr/lib/postgresql/16/bin/postgres";
	CHECK_EQ_U(policy_match(&p, &ev, 0, 1, &m), 1);
	CHECK(strcmp(m.name, "postgres-data") == 0,
	      "hook: write matches LSM rewrite so ignore is not skipped");

	policy_set_init(&p);
	CHECK_EQ_U(policy_parse_buffer(&p, tgid_ignore), 0);
	memset(&ev, 0, sizeof(ev));
	ev.hook = EG_HOOK_CANARY;
	ev.tgid = 77;
	CHECK_EQ_U(policy_match(&p, &ev, 0, 0, &m), 1);
	CHECK(policy_selector_hard(&p, &m), "tgid ignore is a hard selector");

	CHECK(lsm_hook_matches(LSM_HOOK_WRITE, LSM_HOOK_REWRITE),
	      "kernel hook: write matches rewrite");
	CHECK(!lsm_hook_matches(LSM_HOOK_WRITE, LSM_HOOK_UNLINK),
	      "kernel hook: write does not match unlink");
	CHECK(lsm_uneval_aborts(EG_ACT_IGNORE) && !lsm_uneval_aborts(LSM_ACT_DENY),
	      "unevaluable deny does not abort later rules");
	CHECK(EG_SCOPE_COMP_LEN + 1 == 33, "exe name buffer holds 32 chars plus NUL");
	CHECK(strcmp(LSM_POL_HOST_CTR, "-") == 0, "host container sentinel");

	policy_set_init(&p);
	CHECK_EQ_U(policy_parse_buffer(&p, root_tgid), 0);
	memset(&ev, 0, sizeof(ev));
	ev.hook = EG_HOOK_REWRITE;
	ev.path = "/tmp/x";
	ev.tgid = 99;
	CHECK_EQ_U(policy_match(&p, &ev, 0, 1, &m), 0);
	CHECK(!m.matched, "unbound path:/ + tgid deny does not match without inodes");

	policy_set_init(&p);
	CHECK_EQ_U(policy_parse_buffer(&p, tgid_ignore), 0);
	memset(&ev, 0, sizeof(ev));
	ev.hook = EG_HOOK_CANARY;
	ev.path = "/tmp/canary";
	CHECK_EQ_U(policy_match(&p, &ev, 0, 0, &m), 0);
	CHECK(!policy_selector_hard(&p, &m), "unmatched canary is not a hard selector");

	{
		const char *path_only_ignore =
			"- name: path-canary\n"
			"  hook: canary\n"
			"  selector:\n"
			"    path: /tmp\n"
			"  action: ignore\n";

		policy_set_init(&p);
		CHECK_EQ_U(policy_parse_buffer(&p, path_only_ignore), 0);
		memset(&ev, 0, sizeof(ev));
		ev.hook = EG_HOOK_CANARY;
		ev.path = "/tmp/canary";
		CHECK_EQ_U(policy_match(&p, &ev, 0, 0, &m), 1);
		CHECK(!policy_selector_hard(&p, &m),
		      "path-only ignore is not a hard selector");
	}

	{
		/* Kernel first-match loop: unevaluable deny continues. */
		int evs[] = { -1, 1 };
		unsigned char acts[] = { LSM_ACT_DENY, LSM_ACT_DENY };
		int fail_open = 0;
		int denied = 0;
		unsigned i;

		for (i = 0; i < 2; i++) {
			if (evs[i] < 0) {
				if (lsm_uneval_aborts(acts[i])) {
					fail_open = 1;
					break;
				}
				continue;
			}
			if (evs[i] == 0)
				continue;
			denied = acts[i] == LSM_ACT_DENY;
			break;
		}
		CHECK(!fail_open && denied,
		      "unevaluable deny does not hide a later deny");
	}

	{
		int evs[] = { -1, 1 };
		unsigned char acts[] = { EG_ACT_IGNORE, LSM_ACT_DENY };
		int fail_open = 0;
		int denied = 0;
		unsigned i;

		for (i = 0; i < 2; i++) {
			if (evs[i] < 0) {
				if (lsm_uneval_aborts(acts[i])) {
					fail_open = 1;
					break;
				}
				continue;
			}
			if (evs[i] == 0)
				continue;
			denied = acts[i] == LSM_ACT_DENY;
			break;
		}
		CHECK(fail_open && !denied,
		      "unevaluable ignore still fails open before later deny");
	}

	{
		const char *container_then_deny =
			"- name: only-container\n"
			"  hook: any\n"
			"  selector:\n"
			"    container: abcdef0123456789\n"
			"  action: deny\n"
			"- name: docs-deny\n"
			"  hook: any\n"
			"  selector:\n"
			"    tgid: 5\n"
			"  action: deny\n";

		policy_set_init(&p);
		CHECK_EQ_U(policy_parse_buffer(&p, container_then_deny), 0);
		memset(&ev, 0, sizeof(ev));
		ev.hook = EG_HOOK_REWRITE;
		ev.tgid = 5;
		CHECK_EQ_U(policy_match(&p, &ev, 0, 1, &m), 1);
		CHECK(strcmp(m.name, "docs-deny") == 0,
		      "host process skips container deny and hits later tgid deny");
	}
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
		"    path: home/alice\n"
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
		"    path: /home//alice/Documents/\n"
		"  action: score\n";

	CHECK_EQ_U(policy_normalize_path(norm, sizeof(norm),
					 "/home//alice/Documents/"),
		   0);
	CHECK(strcmp(norm, "/home/alice/Documents") == 0, "collapse and strip");
	CHECK(policy_normalize_path(norm, sizeof(norm), "/home/./x") != 0,
	      "dot component refused");

	policy_set_init(&p);
	CHECK_EQ_U(policy_parse_buffer(&p, yaml), 0);
	CHECK(strcmp(p.rules[0].path, "/home/alice/Documents") == 0,
	      "parsed path is normalized");

	memset(&ev, 0, sizeof(ev));
	ev.hook = EG_HOOK_WRITE;
	ev.path = "/home/alice/Documents/a";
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
		"    path: /home/alice/Documents\n"
		"  action: ignore\n"
		"- name: deny-docs\n"
		"  hook: write\n"
		"  selector:\n"
		"    path: /home/alice/Documents\n"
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
	p.rules[0].inos[0].dev = 8;
	p.rules[0].inos[0].ino = 100;
	p.rules[0].nino = 1;
	p.rules[1].inos[0].dev = 8;
	p.rules[1].inos[0].ino = 100;
	p.rules[1].nino = 1;

	memset(&ev, 0, sizeof(ev));
	ev.hook = EG_HOOK_WRITE;
	ev.path = "/home/alice/Documents/a";
	ev.have_ino = 1;
	ev.dev = 8;
	ev.ino = 101;
	{
		struct eg_ino_key anc[2];

		memset(anc, 0, sizeof(anc));
		anc[0].dev = 8;
		anc[0].ino = 101;
		anc[1].dev = 8;
		anc[1].ino = 100;
		ev.anc = anc;
		ev.nanc = 2;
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
	}

	ev.anc = NULL;
	ev.nanc = 0;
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

static int rule_equal(const struct eg_policy_rule *a,
		     const struct eg_policy_rule *b)
{
	if (strcmp(a->name, b->name) != 0)
		return 0;
	if (a->hook != b->hook || a->action != b->action)
		return 0;
	if (a->has_path != b->has_path || a->has_binary != b->has_binary ||
	    a->has_cgroup != b->has_cgroup || a->has_uid != b->has_uid ||
	    a->has_container != b->has_container ||
	    a->binary_prefix != b->binary_prefix || a->uid != b->uid)
		return 0;
	if (strcmp(a->path, b->path) != 0 || strcmp(a->binary, b->binary) != 0 ||
	    strcmp(a->cgroup, b->cgroup) != 0 ||
	    strcmp(a->container, b->container) != 0)
		return 0;
	return 1;
}

static const struct eg_policy_rule *rule_named(const struct policy_set *p,
					      const char *name)
{
	unsigned i;

	for (i = 0; i < p->nrules; i++) {
		if (strcmp(p->rules[i].name, name) == 0)
			return &p->rules[i];
	}
	return NULL;
}

static int rule_index(const struct policy_set *p, const char *name)
{
	unsigned i;

	for (i = 0; i < p->nrules; i++) {
		if (strcmp(p->rules[i].name, name) == 0)
			return (int)i;
	}
	return -1;
}

static void test_cgroup_component_prefix(void)
{
	struct policy_set p;
	struct policy_event ev;
	struct policy_match m;
	const char *yaml =
		"- name: engine\n"
		"  hook: write\n"
		"  selector:\n"
		"    cgroup: docker-\n"
		"  action: nofreeze\n"
		"- name: cgroupfs\n"
		"  hook: write\n"
		"  selector:\n"
		"    cgroup: docker\n"
		"  action: score\n";

	policy_set_init(&p);
	CHECK_EQ_U(policy_parse_buffer(&p, yaml), 0);

	memset(&ev, 0, sizeof(ev));
	ev.hook = EG_HOOK_WRITE;
	ev.cgroup_path =
		"/user.slice/user-1000.slice/user@1000.service/docker-abc.scope/container";
	CHECK_EQ_U(policy_match(&p, &ev, 0, 0, &m), 1);
	CHECK(strcmp(m.name, "engine") == 0, "docker- matches docker-<id>.scope");

	ev.cgroup_path = "0::/system.slice/notdocker-abc.scope";
	CHECK_EQ_U(policy_match(&p, &ev, 0, 0, &m), 0);
	CHECK(!m.matched, "docker- is not a substring of notdocker-");

	ev.cgroup_path = "/docker/0123456789abcdef";
	CHECK_EQ_U(policy_match(&p, &ev, 0, 0, &m), 1);
	CHECK(strcmp(m.name, "cgroupfs") == 0,
	      "bare docker matches a cgroupfs directory, not the scope prefix");

	ev.cgroup_path = "/system.slice/docker-abc.scope";
	CHECK_EQ_U(policy_match(&p, &ev, 0, 0, &m), 1);
	CHECK(strcmp(m.name, "engine") == 0, "scope prefix wins over the directory name");

	policy_set_init(&p);
	CHECK_EQ_U(policy_parse_buffer(&p,
				       "- name: cgroupfs\n"
				       "  hook: write\n"
				       "  selector:\n"
				       "    cgroup: docker\n"
				       "  action: score\n"),
		   0);
	ev.cgroup_path = "/system.slice/docker-abc.scope";
	CHECK_EQ_U(policy_match(&p, &ev, 0, 0, &m), 0);
	CHECK(!m.matched, "bare docker does not match docker-<id>.scope");
	ev.cgroup_path = "/docker/0123456789abcdef";
	CHECK_EQ_U(policy_match(&p, &ev, 0, 0, &m), 1);
}

static void test_area_presets(void)
{
	struct policy_set compiled;
	struct policy_set from_file;
	struct policy_set swapped;
	struct policy_event ev;
	struct policy_match m;
	const char *order_a[] = { "etc", "documents", "service", "scratch" };
	const char *order_b[] = { "scratch", "home", "service-data", "/etc" };
	const char *dup[] = { "documents", "home" };
	const char *bad[] = { "namespace" };
	const char *docs[] = { "documents" };
	const char *etc_only[] = { "etc" };
	const char *scratch_only[] = { "scratch" };
	const char *service_only[] = { "service-data" };
	const struct eg_policy_rule *r;
	unsigned i;
	const char *user_first =
		"- name: keep-tmp-tool\n"
		"  hook: write\n"
		"  selector:\n"
		"    path: /tmp\n"
		"    binary: /usr/bin/rsync\n"
		"  action: score\n";

	CHECK(policy_area_id("home") == EG_AREA_DOCUMENTS, "home aliases documents");
	CHECK(policy_area_id("service") == EG_AREA_SERVICE, "service aliases service-data");
	CHECK(policy_area_id("/etc") == EG_AREA_ETC, "/etc aliases etc");
	CHECK(policy_area_id("pod") < 0, "kubernetes-shaped name is not an area");
	CHECK(strcmp(policy_area_name(EG_AREA_SERVICE), "service-data") == 0,
	      "canonical service name");

	policy_set_init(&compiled);
	CHECK(policy_compile_areas(NULL, order_a, 1) == -EINVAL, "null set");
	CHECK_EQ_U(policy_compile_areas(&compiled, NULL, 0), 0);
	CHECK_EQ_U(compiled.nrules, 0);
	CHECK(policy_compile_areas(&compiled, bad, 1) == -EINVAL, "unknown area");
	CHECK(policy_compile_areas(&compiled, dup, 2) == -EEXIST, "alias is the same area");
	CHECK_EQ_U(compiled.nrules, 0);

	CHECK_EQ_U(policy_compile_areas(&compiled, order_a, 4), 0);
	policy_set_init(&swapped);
	CHECK_EQ_U(policy_compile_areas(&swapped, order_b, 4), 0);
	CHECK_EQ_U(compiled.nrules, swapped.nrules);
	CHECK(compiled.nrules > 0, "areas compile to rules");
	for (i = 0; i < compiled.nrules; i++) {
		CHECK(rule_equal(&compiled.rules[i], &swapped.rules[i]),
		      "compile order is fixed, not flag order");
		CHECK(compiled.rules[i].action == EG_ACT_IGNORE ||
			      compiled.rules[i].action == EG_ACT_SCORE,
		      "presets do not name deny or freeze");
		CHECK(!compiled.rules[i].has_container,
		      "presets do not select a container id");
	}

	policy_set_init(&from_file);
	CHECK_EQ_U(policy_parse_file(&from_file, "examples/areas.yaml"), 0);
	CHECK_EQ_U(from_file.nrules, compiled.nrules);
	for (i = 0; i < compiled.nrules; i++) {
		CHECK(rule_equal(&compiled.rules[i], &from_file.rules[i]),
		      "examples/areas.yaml is the compiled policy");
	}

	r = rule_named(&compiled, "scratch-tmp");
	CHECK(r && r->has_path && !r->has_binary && !r->has_cgroup && !r->has_uid,
	      "scratch ignore is path-only");
	CHECK(r && strcmp(r->path, "/tmp") == 0, "scratch path");
	r = rule_named(&compiled, "service-postgres");
	CHECK(r && r->binary_prefix && !r->has_cgroup,
	      "host postgres rule has a binary prefix and no cgroup");
	CHECK(r && strcmp(r->binary, "/usr/lib/postgresql") == 0,
	      "trailing slash on the binary is a directory prefix");
	r = rule_named(&compiled, "service-postgres-libpod");
	CHECK(r && r->has_cgroup && strcmp(r->cgroup, "libpod-") == 0,
	      "container postgres is selected by cgroup label");
	CHECK(rule_index(&compiled, "scratch-tmp") >= 0 &&
		      rule_index(&compiled, "scratch-tmp") <
			      rule_index(&compiled, "service-postgres"),
	      "scratch is compiled before service data");
	CHECK(rule_index(&compiled, "etc-motd") >= 0 &&
		      rule_index(&compiled, "etc-motd") <
			      rule_index(&compiled, "etc-watch"),
	      "motd ignore matches before /etc score");
	CHECK(rule_index(&compiled, "etc-watch") >= 0 &&
		      rule_index(&compiled, "etc-watch") <
			      rule_index(&compiled, "documents-home"),
	      "documents score is after /etc");

	memset(&ev, 0, sizeof(ev));
	ev.hook = EG_HOOK_REWRITE;
	ev.path = "/home/alice/Documents/notes.pdf";
	ev.binary = "/usr/bin/unknown-writer";
	CHECK_EQ_U(policy_match(&compiled, &ev, 0, 0, &m), 1);
	CHECK(strcmp(m.name, "documents-home") == 0, "documents scores a rewrite");
	CHECK_EQ_U(m.action, EG_ACT_SCORE);
	CHECK_EQ_U(m.effective, EG_ACT_SCORE);
	CHECK(!m.inert, "score is live without freeze or deny flags");

	ev.hook = EG_HOOK_WRITE;
	ev.path = "/home/alice/Desktop/photo.jpg";
	CHECK_EQ_U(policy_match(&compiled, &ev, 0, 0, &m), 1);
	CHECK(strcmp(m.name, "documents-home") == 0,
	      "desktop files under /home score, which is where magic flips are counted");

	ev.hook = EG_HOOK_CANARY;
	ev.path = "/root/Documents/Invoice.pdf";
	CHECK_EQ_U(policy_match(&compiled, &ev, 0, 0, &m), 1);
	CHECK(strcmp(m.name, "documents-root") == 0, "root documents score canaries");

	ev.path = "/home2/alice/notes";
	CHECK_EQ_U(policy_match(&compiled, &ev, 0, 0, &m), 0);
	CHECK(!m.matched, "/home is not a prefix of /home2");

	ev.hook = EG_HOOK_CANARY;
	ev.path = "/tmp/Invoice-abcdef.pdf";
	ev.binary = "/usr/bin/vim";
	CHECK_EQ_U(policy_match(&compiled, &ev, 0, 0, &m), 1);
	CHECK(strcmp(m.name, "scratch-tmp") == 0, "canary under /tmp matches scratch");
	CHECK_EQ_U(m.action, EG_ACT_IGNORE);
	r = rule_named(&compiled, m.name);
	CHECK(r && r->has_path && !r->has_binary && !r->has_cgroup && !r->has_uid &&
		      !r->has_container,
	      "path-only scratch ignore does not hide the canary");

	ev.hook = EG_HOOK_WRITE;
	ev.path = "/tmp/eg-high";
	ev.have_unique = 1;
	ev.unique_inodes = 2;
	CHECK_EQ_U(policy_match(&compiled, &ev, 0, 0, &m), 0);
	CHECK(!m.matched, "scratch ignore does not cover a mixed window");
	ev.have_unique = 0;
	ev.unique_inodes = 0;

	ev.path = "/tmp2/file";
	CHECK_EQ_U(policy_match(&compiled, &ev, 0, 0, &m), 0);
	CHECK(!m.matched, "/tmp does not match /tmp2");

	ev.path = "/var/cache/apt/archives/pkg.deb";
	CHECK_EQ_U(policy_match(&compiled, &ev, 0, 0, &m), 1);
	CHECK(strcmp(m.name, "scratch-cache") == 0, "cache is scratch");
	ev.path = "/var/log/syslog";
	CHECK_EQ_U(policy_match(&compiled, &ev, 0, 0, &m), 1);
	CHECK(strcmp(m.name, "scratch-log") == 0, "logs are scratch");

	ev.hook = EG_HOOK_WRITE;
	ev.path = "/var/lib/postgresql/16/main/pg_wal/000000010000000000000001";
	ev.binary = "/usr/lib/postgresql/16/bin/postgres";
	ev.cgroup_path =
		"/user.slice/user-1000.slice/user@1000.service/user.slice/libpod-abcdef.scope/container";
	CHECK_EQ_U(policy_match(&compiled, &ev, 0, 0, &m), 1);
	CHECK(strcmp(m.name, "service-postgres-libpod") == 0,
	      "podman postgres matches the cgroup rule");
	CHECK_EQ_U(m.action, EG_ACT_IGNORE);

	ev.cgroup_path = "/system.slice/docker-0123.scope";
	CHECK_EQ_U(policy_match(&compiled, &ev, 0, 0, &m), 1);
	CHECK(strcmp(m.name, "service-postgres-docker") == 0, "docker scope label");

	ev.cgroup_path = "/user.slice/user-1000.slice/session-3.scope";
	CHECK_EQ_U(policy_match(&compiled, &ev, 0, 0, &m), 1);
	CHECK(strcmp(m.name, "service-postgres") == 0,
	      "host postgres has no cgroup selector");

	ev.binary = "/usr/lib/postgresql-evil/bin/postgres";
	CHECK_EQ_U(policy_match(&compiled, &ev, 0, 0, &m), 0);
	CHECK(!m.matched, "postgresql prefix does not match postgresql-evil");

	ev.binary = "/tmp/encrypt";
	ev.cgroup_path = "/system.slice/libpod-abcdef.scope";
	ev.path = "/var/lib/postgresql/16/main/base/1/123";
	CHECK_EQ_U(policy_match(&compiled, &ev, 0, 0, &m), 0);
	CHECK(!m.matched, "another binary in a container still scores postgres data");
	CHECK_EQ_U(m.effective, EG_ACT_SCORE);

	ev.binary = "/usr/local/bin/postgres";
	ev.cgroup_path =
		"/user.slice/user-1000.slice/user@1000.service/libpod-abcdef.scope";
	CHECK_EQ_U(policy_match(&compiled, &ev, 0, 0, &m), 1);
	CHECK(strcmp(m.name, "service-postgres-local") == 0,
	      "image binary still ignored on the data directory");

	ev.binary = "/usr/bin/postgres";
	ev.path = "/var/lib/pgsql/16/data/pg_wal/x";
	ev.cgroup_path = "/user.slice/user-1000.slice/session-1.scope";
	CHECK_EQ_U(policy_match(&compiled, &ev, 0, 0, &m), 1);
	CHECK(strcmp(m.name, "service-postgres-pgsql") == 0, "pgsql data dir");

	ev.path = "/var/lib/postgresql2/data";
	CHECK_EQ_U(policy_match(&compiled, &ev, 0, 0, &m), 0);
	CHECK(!m.matched, "postgresql is not a prefix of postgresql2");

	ev.binary = "/usr/sbin/mysqld";
	ev.path = "/var/lib/mysql/ib_logfile0";
	CHECK_EQ_U(policy_match(&compiled, &ev, 0, 0, &m), 1);
	CHECK(strcmp(m.name, "service-mysql") == 0, "mysql data");
	ev.binary = "/usr/sbin/mariadbd";
	CHECK_EQ_U(policy_match(&compiled, &ev, 0, 0, &m), 1);
	CHECK(strcmp(m.name, "service-mariadb") == 0, "mariadb data");
	ev.binary = "/usr/bin/redis-server";
	ev.path = "/var/lib/redis/appendonly.aof";
	CHECK_EQ_U(policy_match(&compiled, &ev, 0, 0, &m), 1);
	CHECK(strcmp(m.name, "service-redis") == 0, "redis data");

	ev.binary = "/usr/bin/apt-get";
	ev.path = "/etc/apt/sources.list";
	ev.cgroup_path = NULL;
	CHECK_EQ_U(policy_match(&compiled, &ev, 0, 0, &m), 1);
	CHECK(strcmp(m.name, "etc-apt-get") == 0, "package tool writes under /etc are ignored");
	ev.binary = "/usr/bin/vim";
	ev.path = "/etc/hosts";
	CHECK_EQ_U(policy_match(&compiled, &ev, 0, 0, &m), 1);
	CHECK(strcmp(m.name, "etc-watch") == 0, "/etc is scored for other binaries");

	ev.hook = EG_HOOK_CANARY;
	ev.path = "/etc/update-motd.d/00-header";
	ev.binary = "/etc/update-motd.d/00-header";
	CHECK_EQ_U(policy_match(&compiled, &ev, 0, 0, &m), 1);
	CHECK(strcmp(m.name, "etc-motd") == 0, "motd path ignore wins over the exe rule");
	r = rule_named(&compiled, "etc-motd");
	CHECK(r && r->has_path && !r->has_binary, "motd path ignore stays path-only");

	policy_set_init(&compiled);
	CHECK_EQ_U(policy_parse_buffer(&compiled, user_first), 0);
	CHECK_EQ_U(policy_compile_areas(&compiled, scratch_only, 1), 0);
	memset(&ev, 0, sizeof(ev));
	ev.hook = EG_HOOK_WRITE;
	ev.path = "/tmp/backup";
	ev.binary = "/usr/bin/rsync";
	CHECK_EQ_U(policy_match(&compiled, &ev, 0, 0, &m), 1);
	CHECK(strcmp(m.name, "keep-tmp-tool") == 0,
	      "a policy file rule matches before area presets");
	ev.binary = "/usr/bin/dd";
	CHECK_EQ_U(policy_match(&compiled, &ev, 0, 0, &m), 1);
	CHECK(strcmp(m.name, "scratch-tmp") == 0, "other /tmp writers hit scratch");

	policy_set_init(&compiled);
	CHECK_EQ_U(policy_compile_areas(&compiled, docs, 1), 0);
	CHECK(rule_named(&compiled, "documents-home") != NULL, "documents area");
	CHECK(rule_named(&compiled, "scratch-tmp") == NULL, "documents does not pull scratch");

	policy_set_init(&compiled);
	CHECK_EQ_U(policy_compile_areas(&compiled, etc_only, 1), 0);
	memset(&ev, 0, sizeof(ev));
	ev.hook = EG_HOOK_WRITE;
	ev.path = "/var/cache/apt/archives/x.deb";
	ev.binary = "/usr/bin/apt-get";
	CHECK_EQ_U(policy_match(&compiled, &ev, 0, 0, &m), 0);
	CHECK(!m.matched, "etc area does not ignore apt outside /etc");

	policy_set_init(&compiled);
	CHECK_EQ_U(policy_compile_areas(&compiled, service_only, 1), 0);
	CHECK(rule_named(&compiled, "service-postgres") != NULL, "service area");
	CHECK(rule_named(&compiled, "documents-home") == NULL, "service does not score home");
}

int main(void)
{
	test_parse_and_first_match();
	test_inode_prefix_and_nofreeze();
	test_inert_deny_freeze();
	test_tgid_and_inode_deny();
	test_review_regressions();
	test_rejects();
	test_no_policy_and_log();
	test_normalize_and_cgroup();
	test_mixed_inode_ignore_vs_deny();
	test_file_load();
	test_bind_tmp_inode();
	test_overlong_fd_path();
	test_cgroup_component_prefix();
	test_area_presets();
	return check_finish("test_policy");
}
