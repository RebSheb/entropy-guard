/* SPDX-License-Identifier: Dual BSD/GPL
 *
 * pwritev2 writes both segments. The sampler keeps the first segment only.
 */

#define _GNU_SOURCE

#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <sys/uio.h>

#include "iov_sample.h"
#include "check.h"

int main(void)
{
	char path[] = "/tmp/eg-pwritev2-XXXXXX";
	unsigned char first[300];
	unsigned char second[16];
	unsigned char got[300];
	unsigned char sample[256];
	struct iovec iov[2];
	struct eg_iov_seg seg;
	ssize_t n;
	int fd;
	unsigned i;

	fd = mkstemp(path);
	CHECK(fd >= 0, "temp file");
	if (fd < 0)
		return check_finish("test_pwritev2");
	for (i = 0; i < sizeof(first); i++)
		first[i] = (unsigned char)(i & 0xff);
	memset(second, 0x5a, sizeof(second));
	iov[0].iov_base = first;
	iov[0].iov_len = sizeof(first);
	iov[1].iov_base = second;
	iov[1].iov_len = sizeof(second);
	n = pwritev2(fd, iov, 2, 0, 0);
	CHECK_EQ_U((unsigned)n, sizeof(first) + sizeof(second));
	CHECK(pread(fd, got, sizeof(got), 0) == (ssize_t)sizeof(first),
	      "first segment landed");
	CHECK(memcmp(got, first, sizeof(first)) == 0, "first segment bytes");
	CHECK(pread(fd, got, sizeof(second), sizeof(first)) == (ssize_t)sizeof(second),
	      "second segment landed");
	CHECK(memcmp(got, second, sizeof(second)) == 0, "second segment bytes");

	seg.base = first;
	seg.len = sizeof(first);
	n = (ssize_t)eg_iov_sample(&seg, 1, 0, 1000, sample, sizeof(sample));
	CHECK_EQ_U((unsigned)n, sizeof(sample));
	CHECK(memcmp(sample, first, sizeof(sample)) == 0,
	      "sample is the first 256 bytes of the first segment");

	{
		unsigned char tiny[4] = { 1, 2, 3, 4 };
		unsigned char big[4096];
		struct eg_iov_seg short_first[2];

		memset(big, 0xab, sizeof(big));
		short_first[0].base = tiny;
		short_first[0].len = sizeof(tiny);
		short_first[1].base = big;
		short_first[1].len = sizeof(big);
		n = (ssize_t)eg_iov_sample(short_first, 2, 0, 5000, sample, sizeof(sample));
		CHECK_EQ_U((unsigned)n, sizeof(tiny));
		CHECK(memcmp(sample, tiny, sizeof(tiny)) == 0,
		      "a 4-byte first iovec is not extended into the next");
		short_first[0].base = NULL;
		CHECK_EQ_U(eg_iov_sample(short_first, 2, 0, 5000, sample, sizeof(sample)),
			   0);
	}
	close(fd);
	unlink(path);
	return check_finish("test_pwritev2");
}
