/* SPDX-License-Identifier: Dual BSD/GPL
 *
 * First-segment sample of a vectored write. The probe copies at most the
 * remainder of the first iovec (never the next segment) and still counts
 * the full iter length toward the window. A NULL base accounts bytes
 * and skips Shannon.
 *
 * Copyright (c) 2026. All rights reserved. Personal project; not open source.
 */

#ifndef ENTROPY_GUARD_IOV_SAMPLE_H
#define ENTROPY_GUARD_IOV_SAMPLE_H

#include <string.h>

struct eg_iov_seg {
	const unsigned char *base;
	unsigned len;
};

/* Copy up to dst_sz bytes from the first segment, starting at offset,
 * and never more than count bytes. Returns the number copied.
 */
static inline unsigned eg_iov_sample(const struct eg_iov_seg *segs, unsigned nseg,
				    unsigned offset, unsigned count,
				    unsigned char *dst, unsigned dst_sz)
{
	unsigned avail, n;

	if (!segs || nseg == 0 || !dst || dst_sz == 0 || count == 0)
		return 0;
	if (offset >= segs[0].len || !segs[0].base)
		return 0;
	avail = segs[0].len - offset;
	if (avail > count)
		avail = count;
	n = avail > dst_sz ? dst_sz : avail;
	memcpy(dst, segs[0].base + offset, n);
	return n;
}

#endif /* ENTROPY_GUARD_IOV_SAMPLE_H */
