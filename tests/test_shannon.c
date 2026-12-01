/* SPDX-License-Identifier: Dual BSD/GPL
 *
 * Userspace Shannon sketch vs known buffers. Independent float check on a
 * high-entropy fixture; Q16.16 millibits is the probe's contract.
 */

#include <math.h>
#include <stdint.h>
#include <string.h>

#include "shannon.h"
#include "check.h"

static void fill_const(__u8 *buf, __u32 n, __u8 v)
{
	memset(buf, v, n);
}

static void fill_unique(__u8 *buf)
{
	unsigned i;

	for (i = 0; i < ENTROPY_SAMPLE_SIZE; i++)
		buf[i] = (__u8)i;
}

/* Numerical Recipes LCG; deterministic high-entropy-looking sample. */
static void fill_lcg(__u8 *buf, __u32 n, __u32 seed)
{
	unsigned i;
	__u32 x = seed;

	for (i = 0; i < n; i++) {
		x = x * 1664525u + 1013904223u;
		buf[i] = (__u8)(x >> 24);
	}
}

static double shannon_float(const __u8 *buf, __u32 n)
{
	unsigned count[ENTROPY_HIST_BINS];
	unsigned i;
	double h = 0.0;
	double nn = (double)n;

	memset(count, 0, sizeof(count));
	for (i = 0; i < n; i++)
		count[buf[i]]++;
	for (i = 0; i < ENTROPY_HIST_BINS; i++) {
		if (count[i] == 0)
			continue;
		{
			double p = (double)count[i] / nn;

			h -= p * log2(p);
		}
	}
	return h;
}

static void test_analytical(void)
{
	__u8 buf[ENTROPY_SAMPLE_SIZE];
	unsigned i;

	fill_const(buf, ENTROPY_SAMPLE_SIZE, 0);
	CHECK_EQ_U(shannon_mbit_of(buf, ENTROPY_SAMPLE_SIZE), 0);

	fill_const(buf, ENTROPY_SAMPLE_SIZE, 0xa5);
	CHECK_EQ_U(shannon_mbit_of(buf, ENTROPY_SAMPLE_SIZE), 0);

	fill_unique(buf);
	CHECK_EQ_U(shannon_mbit_of(buf, ENTROPY_SAMPLE_SIZE), ENTROPY_MAX_MBIT);

	/* 128 zeros + 128 ones => H = 1.000 bit */
	memset(buf, 0, ENTROPY_SAMPLE_SIZE);
	memset(buf + 128, 0xff, 128);
	CHECK_EQ_U(shannon_mbit_of(buf, ENTROPY_SAMPLE_SIZE), 1000);

	CHECK_EQ_U(shannon_mbit_of(buf, 0), 0);
	CHECK_EQ_U(shannon_mbit_of(buf, 1), 0);

	/* log2 table sanity: log2(1)=0, log2(2)=1, log2(256)=8 */
	CHECK_EQ_U(log2_q16[1], 0);
	CHECK_EQ_U(log2_q16[2], 65536);
	CHECK_EQ_U(log2_q16[256], 524288);

	/* histogram path: n=256 unique still 8.000 after explicit hist */
	{
		__u32 count[ENTROPY_HIST_BINS];

		fill_unique(buf);
		shannon_hist_clear(count);
		shannon_hist_add(count, buf, ENTROPY_SAMPLE_SIZE);
		for (i = 0; i < ENTROPY_HIST_BINS; i++)
			CHECK_EQ_U(count[i], 1);
		CHECK_EQ_U(shannon_mbit(count, ENTROPY_SAMPLE_SIZE),
			   ENTROPY_MAX_MBIT);
	}
}

static void test_high_entropy_fixture(void)
{
	__u8 buf[ENTROPY_SAMPLE_SIZE];
	__u16 mbit;
	double h;
	double q;

	fill_lcg(buf, ENTROPY_SAMPLE_SIZE, 0x9e3779b9u);
	mbit = shannon_mbit_of(buf, ENTROPY_SAMPLE_SIZE);
	h = shannon_float(buf, ENTROPY_SAMPLE_SIZE);
	q = (double)mbit / 1000.0;

	/* LCG bytes are not a cipher; they should still be high-entropy. */
	CHECK(mbit >= 7000, "LCG fixture millibits=%u, want >= 7000", mbit);
	CHECK(fabs(q - h) < 0.002, "Q16 millibits %.3f vs float %.6f (delta %.6f)",
	      q, h, fabs(q - h));
}

int main(void)
{
	test_analytical();
	test_high_entropy_fixture();
	return check_finish("test_shannon");
}
