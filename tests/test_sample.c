/* SPDX-License-Identifier: Dual BSD/GPL
 *
 * Shannon sampling policy: balanced / detect / perf, and per-write decide.
 * Does not attach a probe.
 */

#include "sample.h"
#include "check.h"

static void test_balanced_quiet_loop(void)
{
	struct entropy_sample_cfg c = entropy_sample_cfg_balanced();
	unsigned i;
	unsigned hits = 0;

	CHECK_EQ_U(c.first_k, 2);
	CHECK_EQ_U(c.inode_cap, 32);
	CHECK_EQ_U(c.every_n, 16);
	CHECK_EQ_U(c.escalate_mbit, 6000);
	CHECK_EQ_U(c.sample_all, 0);

	/* One inode, 64 writes: first 2 + every 16th (16,32,48,64) = 6. */
	for (i = 0; i < 64; i++) {
		int new_inode = (i == 0);
		__u32 unique = new_inode ? 1 : 1;

		if (entropy_should_sample(&c, i, new_inode, unique, 0))
			hits++;
	}
	CHECK_EQ_U(hits, 6);
}

static void test_first_inode_cap(void)
{
	struct entropy_sample_cfg c = entropy_sample_cfg_balanced();
	unsigned i;
	unsigned hits = 0;

	c.first_k = 0;
	c.every_n = 0;
	c.inode_cap = 3;

	for (i = 0; i < 8; i++) {
		if (entropy_should_sample(&c, i, 1, i + 1, 0))
			hits++;
	}
	CHECK_EQ_U(hits, 3);
}

static void test_detect_and_escalate(void)
{
	struct entropy_sample_cfg d = entropy_sample_cfg_detect();
	struct entropy_sample_cfg c = entropy_sample_cfg_balanced();
	unsigned i;

	CHECK_EQ_U(d.sample_all, 1);
	for (i = 0; i < 20; i++)
		CHECK(entropy_should_sample(&d, i, 0, 1, 0),
		      "detect samples write %u", i);

	for (i = 3; i < 10; i++)
		CHECK(entropy_should_sample(&c, i, 0, 1, 1),
		      "escalated tgid samples write %u", i);

	CHECK(!entropy_should_sample(&c, 5, 0, 1, 0),
	      "write 6 on one inode is not first_k or every-16");
}

static void test_perf_thinner(void)
{
	struct entropy_sample_cfg c = entropy_sample_cfg_perf();
	unsigned i;
	unsigned hits = 0;

	CHECK_EQ_U(c.first_k, 1);
	CHECK_EQ_U(c.every_n, 32);
	for (i = 0; i < 64; i++) {
		int new_inode = (i == 0);

		if (entropy_should_sample(&c, i, new_inode, 1, 0))
			hits++;
	}
	/* first write + 32 + 64 = 3 */
	CHECK_EQ_U(hits, 3);
}

static void test_null_cfg_samples(void)
{
	CHECK(entropy_should_sample(NULL, 99, 0, 0, 0),
	      "NULL cfg samples (load-safe fallback)");
}

int main(void)
{
	test_balanced_quiet_loop();
	test_first_inode_cap();
	test_detect_and_escalate();
	test_perf_thinner();
	test_null_cfg_samples();
	return check_finish("test_sample");
}
