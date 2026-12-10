/* SPDX-License-Identifier: Dual BSD/GPL
 *
 * Freeze planner: self-skip and dry-run. Does not SIGSTOP other processes.
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <errno.h>

#include "freeze.h"
#include "check.h"

static void test_skip_self(void)
{
	struct freeze_opts o = { 0 };
	struct freeze_result r;
	__u32 self = (__u32)getpid();

	o.enable = true;
	o.skip_tgid = self;
	CHECK_EQ_U(freeze_tgid(&o, self, "dd", 0, &r), 0);
	CHECK(r.skipped_self, "skip_tgid");
	CHECK(!r.dry_run, "not a dry-run skip");

	/* comm is not a skip. enable stays off so this does not signal anyone. */
	o.enable = false;
	o.skip_tgid = self + 1;
	CHECK_EQ_U(freeze_tgid(&o, self + 2, "entropy-guard", 0, &r), 0);
	CHECK(!r.skipped_self, "comm is not a self-skip");
	CHECK(r.dry_run, "observe-only");
}

static void test_dry_run(void)
{
	struct freeze_opts o = { 0 };
	struct freeze_result r;

	o.enable = false;
	o.skip_tgid = 1;
	CHECK_EQ_U(freeze_tgid(&o, 999999, "dd", 0, &r), 0);
	CHECK(r.dry_run, "observe-only freeze is dry-run");
	CHECK(!r.skipped_self, "foreign tgid");
	CHECK(!r.refused, "dd is not protected");
	CHECK_EQ_U(r.sigstop_err, 0);
	CHECK(strncmp(r.target, "pid:999999", 10) == 0, "dry-run names the pid");

	o.cgroup = true;
	snprintf(o.cgroup_path, sizeof(o.cgroup_path),
		 "/system.slice/libpod-%s.scope",
		 "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef");
	CHECK_EQ_U(freeze_tgid(&o, 999999, "dd", 0, &r), 0);
	CHECK(r.dry_run, "container cgroup dry-run");
	CHECK(strstr(r.target, "cgroup:/sys/fs/cgroup/") != NULL,
	      "dry-run names the container cgroup");
	CHECK(strstr(r.target, "libpod-") != NULL, "libpod scope in the target");

	snprintf(o.cgroup_path, sizeof(o.cgroup_path),
		 "/system.slice/libpod-%s.scope/container",
		 "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef");
	CHECK_EQ_U(freeze_tgid(&o, 999999, "dd", 0, &r), 0);
	CHECK(strstr(r.target, "libpod-") != NULL, "nested libpod still named");
	CHECK(strstr(r.target, "/container") == NULL,
	      "dry-run target is the scope not the child");

	{
		char full[300];

		CHECK(freeze_cgroup_plan("/", full, sizeof(full)) == -EPERM,
		      "root cgroup refused");
		CHECK(freeze_cgroup_plan("/user.slice/user-1000.slice/user@1000.service",
					 full, sizeof(full)) == -EPERM,
		      "user service refused");
		CHECK(freeze_cgroup_plan("/user.slice/user-1000.slice/session-1.scope",
					 full, sizeof(full)) == -EPERM,
		      "session scope refused");
		CHECK(freeze_cgroup_plan("/system.slice", full, sizeof(full)) == -EPERM,
		      "system.slice refused");
	}

	CHECK(freeze_procs_contains("1\n999999\n", 999999), "tgid is a member");
	CHECK(!freeze_procs_contains("1\n9999990\n", 999999),
	      "a longer pid is not a prefix match");
	CHECK(freeze_procs_contains("\t42\n", 42), "leading space");
	{
		char state[] = "/tmp/eg-frozen-XXXXXX";
		int fd = mkstemp(state);
		FILE *fp;

		CHECK(fd >= 0, "state file");
		fp = fdopen(fd, "w");
		CHECK(fp != NULL, "state stream");
		if (fp) {
			fputs("/\n/system.slice\n", fp);
			fclose(fp);
		} else if (fd >= 0) {
			close(fd);
		}
		freeze_set_state_path(state);
		freeze_thaw_recorded();
		CHECK(access(state, F_OK) != 0, "recorded freeze file is removed");
		freeze_set_state_path(NULL);
	}
}

static void test_protected_and_pidns(void)
{
	struct freeze_opts o = { 0 };
	struct freeze_result r;
	__u32 self = (__u32)getpid();
	__u64 ticks, again;

	o.enable = true;
	o.init_pidns = true;
	o.skip_tgid = self;
	CHECK_EQ_U(freeze_tgid(&o, 1, "init", 0, &r), 0);
	CHECK(r.refused, "pid 1 refused");
	CHECK(r.why && strcmp(r.why, "protected") == 0, "pid 1 why");
	CHECK_EQ_U(r.sigstop_err, 0);

	o.enable = false;
	CHECK_EQ_U(freeze_tgid(&o, 999999, "sshd", 0, &r), 0);
	CHECK(r.refused, "sshd refused even in dry-run");
	CHECK(r.why && strcmp(r.why, "protected") == 0, "sshd why");
	CHECK(freeze_comm_protected("systemd-logind"), "systemd prefix");
	CHECK(!freeze_comm_protected("dd"), "dd is not protected");

	o.enable = true;
	o.init_pidns = false;
	CHECK_EQ_U(freeze_tgid(&o, 999999, "dd", 0, &r), 0);
	CHECK(r.refused, "freeze outside init pidns");
	CHECK(r.why && strcmp(r.why, "pidns") == 0, "pidns why");

	ticks = freeze_start_ticks(self);
	CHECK(ticks != 0, "own starttime");
	again = freeze_start_ticks(self);
	CHECK_EQ_U(again, ticks);
	o.init_pidns = true;
	o.skip_tgid = 2; /* not self; do not signal — starttime will not match */
	{
		__u64 stale = ticks ^ 1ULL;

		if (!stale)
			stale = 2;
		CHECK_EQ_U(freeze_tgid(&o, self, "dd", stale, &r), 0);
	}
	CHECK(r.refused, "stale starttime");
	CHECK(r.why && strcmp(r.why, "reused") == 0, "reused why");
	CHECK_EQ_U(r.sigstop_err, 0);

	CHECK(freeze_nstgid_line_is_init("NStgid:\t1\n"), "init pidns line");
	CHECK(!freeze_nstgid_line_is_init("NStgid:\t10\t1\n"), "nested pidns line");

	{
		__u32 ppid = 0, pgrp = 0;

		CHECK_EQ_U(freeze_ppid_pgrp(self, &ppid, &pgrp), 0);
		CHECK(ppid != 0, "own ppid");
		CHECK(pgrp != 0, "own pgrp");
	}
}

int main(void)
{
	test_skip_self();
	test_dry_run();
	test_protected_and_pidns();
	return check_finish("test_freeze");
}
