/* SPDX-License-Identifier: Dual BSD/GPL
 *
 * Freeze planner: self-skip and dry-run. Does not SIGSTOP other processes.
 */

#include <unistd.h>

#include "freeze.h"
#include "check.h"

static void test_skip_self(void)
{
	struct freeze_opts o = { 0 };
	struct freeze_result r;
	__u32 self = (__u32)getpid();

	o.enable = true;
	o.skip_tgid = self;
	CHECK_EQ_U(freeze_tgid(&o, self, "dd", &r), 0);
	CHECK(r.skipped_self, "skip_tgid");
	CHECK(!r.dry_run, "not a dry-run skip");

	o.skip_tgid = self + 1;
	CHECK_EQ_U(freeze_tgid(&o, self + 2, "entropy-guard", &r), 0);
	CHECK(r.skipped_self, "skip comm");
}

static void test_dry_run(void)
{
	struct freeze_opts o = { 0 };
	struct freeze_result r;

	o.enable = false;
	o.skip_tgid = 1;
	CHECK_EQ_U(freeze_tgid(&o, 999999, "dd", &r), 0);
	CHECK(r.dry_run, "observe-only freeze is dry-run");
	CHECK(!r.skipped_self, "foreign tgid");
	CHECK_EQ_U(r.sigstop_err, 0);
}

int main(void)
{
	test_skip_self();
	test_dry_run();
	return check_finish("test_freeze");
}
