/* SPDX-License-Identifier: Dual MIT/GPL
 *
 * Byte-histogram Shannon entropy of a sample, in millibits/byte (Q16.16).
 * Shared by the CO-RE probe and userspace tests so the sketch cannot drift.
 */

#ifndef ENTROPY_GUARD_SHANNON_H
#define ENTROPY_GUARD_SHANNON_H

#include "entropy.h"
#include "log2_q16.h"

#ifndef __always_inline
#define __always_inline inline __attribute__((always_inline))
#endif

#define ENTROPY_HIST_BINS 256

#ifdef __BPF__
#define ENTROPY_FOR(var, n) bpf_for((var), 0, (n))
/* Out of line so the histogram loop does not sit on the vfs_write stack. */
#define SHANNON_API __attribute__((noinline)) static
#else
#define ENTROPY_FOR(var, n) for ((var) = 0; (var) < (int)(n); (var)++)
#define SHANNON_API static __always_inline
#endif

SHANNON_API void shannon_hist_clear(__u32 *count)
{
	int i;

	ENTROPY_FOR(i, ENTROPY_HIST_BINS)
		count[i] = 0;
}

SHANNON_API void shannon_hist_add(__u32 *count, const __u8 *sample,
					     __u32 n)
{
	int i;

	if (n > ENTROPY_SAMPLE_SIZE)
		n = ENTROPY_SAMPLE_SIZE;
	ENTROPY_FOR(i, n)
		count[sample[i]]++;
}

SHANNON_API __u16 shannon_mbit(const __u32 *count, __u32 n)
{
	__u64 sum = 0;
	__u64 h_q16;
	__u64 mbit;
	int i;

	if (n == 0 || n > ENTROPY_SAMPLE_SIZE)
		return 0;

	ENTROPY_FOR(i, ENTROPY_HIST_BINS) {
		__u32 c = count[i];

		if (c == 0 || c > ENTROPY_SAMPLE_SIZE)
			continue;
		sum += (__u64)c * log2_q16[c];
	}

	/* H = log2(n) - sum(c_i * log2(c_i)) / n  (Q16.16) */
	h_q16 = log2_q16[n] - sum / n;
	mbit = (h_q16 * 1000) / 65536;
	if (mbit > ENTROPY_MAX_MBIT)
		mbit = ENTROPY_MAX_MBIT;
	return (__u16)mbit;
}

#ifndef __BPF__
static __always_inline __u16 shannon_mbit_of(const __u8 *buf, __u32 n)
{
	__u32 count[ENTROPY_HIST_BINS];

	if (n == 0 || n > ENTROPY_SAMPLE_SIZE)
		return 0;
	shannon_hist_clear(count);
	shannon_hist_add(count, buf, n);
	return shannon_mbit(count, n);
}
#endif

#endif /* ENTROPY_GUARD_SHANNON_H */
