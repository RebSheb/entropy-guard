/* SPDX-License-Identifier: Dual BSD/GPL */

#include <stdio.h>
#include <string.h>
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

	policy_set_init(&p);
	CHECK(policy_parse_buffer(&p, blanket) != 0, "blanket deny refused");
	policy_set_init(&p);
	CHECK(policy_parse_buffer(&p, k8s) != 0, "kubernetes selectors refused");
	policy_set_init(&p);
	CHECK(policy_parse_buffer(&p, nohook) != 0, "hook is required");
	policy_set_init(&p);
	CHECK(policy_parse_buffer(&p, rel) != 0, "relative path refused");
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
}

static void test_bind_tmp_inode(void)
{
	struct policy_set p;
	struct policy_event ev;
	struct policy_match m;
	struct eg_ino_key anc[EG_POLICY_ANC];
	__u32 nanc = 0;
	char yaml[256];
	char cwd[256];

	if (!getcwd(cwd, sizeof(cwd)))
		return;
	snprintf(yaml, sizeof(yaml),
		 "- name: cwd-ignore\n"
		 "  hook: canary\n"
		 "  selector:\n"
		 "    path: %s\n"
		 "  action: ignore\n",
		 cwd);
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

int main(void)
{
	test_parse_and_first_match();
	test_inode_prefix_and_nofreeze();
	test_inert_deny_freeze();
	test_rejects();
	test_no_policy_and_log();
	test_bind_tmp_inode();
	return check_finish("test_policy");
}
