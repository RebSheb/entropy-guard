/* SPDX-License-Identifier: Dual BSD/GPL
 *
 * Per-tgid window aggregation from fake entropy_event records.
 * Does not attach a probe; this is the userspace arithmetic contract.
 */

#include <string.h>

#include "tgid_window.h"
#include "check.h"

static struct entropy_event fake_event(__u32 tgid, __u32 write_len,
				       __u16 entropy_mbit)
{
	struct entropy_event e;

	memset(&e, 0, sizeof(e));
	e.tgid = tgid;
	e.pid = tgid;
	e.write_len = write_len;
	e.sample_len = write_len > ENTROPY_SAMPLE_SIZE ? ENTROPY_SAMPLE_SIZE
						       : (__u16)write_len;
	e.entropy_mbit = entropy_mbit;
	return e;
}

static void test_single_window(void)
{
	struct tgid_window w;
	struct entropy_event a = fake_event(1001, 4096, 7200);
	struct entropy_event b = fake_event(1001, 1024, 0);
	struct entropy_event other = fake_event(2002, 512, 8000);

	tgid_window_init(&w, 1001);
	CHECK_EQ_U(w.writes, 0);
	CHECK_EQ_U(tgid_window_mean_mbit(&w), 0);
	CHECK_EQ_U(w.entropy_max_mbit, 0);

	CHECK_EQ_U(tgid_window_add(&w, &a), 0);
	CHECK_EQ_U(tgid_window_add(&w, &b), 0);
	CHECK_EQ_U(w.tgid, 1001);
	CHECK_EQ_U(w.writes, 2);
	CHECK_EQ_U(w.bytes, 4096 + 1024);
	CHECK_EQ_U(w.entropy_max_mbit, 7200);
	CHECK_EQ_U(tgid_window_mean_mbit(&w), (7200 + 0) / 2);

	CHECK(tgid_window_add(&w, &other) != 0,
	      "mixed tgid should be rejected on a single window");
	CHECK_EQ_U(w.writes, 2);
}

static void test_per_tgid_set(void)
{
	struct tgid_window_set set;
	struct tgid_window *low, *high;
	struct entropy_event e0 = fake_event(10, 256, 0);
	struct entropy_event e1 = fake_event(20, 4096, 7984);
	struct entropy_event e2 = fake_event(10, 256, 1000);
	struct entropy_event e3 = fake_event(20, 4096, 7500);

	memset(&set, 0, sizeof(set));

	CHECK_EQ_U(tgid_window_observe(&set, &e0), 0);
	CHECK_EQ_U(tgid_window_observe(&set, &e1), 0);
	CHECK_EQ_U(tgid_window_observe(&set, &e2), 0);
	CHECK_EQ_U(tgid_window_observe(&set, &e3), 0);
	CHECK_EQ_U(set.used, 2);

	low = tgid_window_lookup(&set, 10);
	high = tgid_window_lookup(&set, 20);
	CHECK(low && high, "both tgids should have windows");
	CHECK_EQ_U(low->writes, 2);
	CHECK_EQ_U(low->bytes, 512);
	CHECK_EQ_U(low->entropy_max_mbit, 1000);
	CHECK_EQ_U(tgid_window_mean_mbit(low), 500);

	CHECK_EQ_U(high->writes, 2);
	CHECK_EQ_U(high->bytes, 8192);
	CHECK_EQ_U(high->entropy_max_mbit, 7984);
	CHECK_EQ_U(tgid_window_mean_mbit(high), (7984 + 7500) / 2);
}

int main(void)
{
	test_single_window();
	test_per_tgid_set();
	return check_finish("test_window");
}
