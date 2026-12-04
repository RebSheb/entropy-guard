/* SPDX-License-Identifier: Dual BSD/GPL */

#include <string.h>

#include "magic.h"
#include "check.h"

static void decide(__u8 prev, int have, const char *bytes, __u32 n, __u16 mbit,
		   struct eg_magic_decision *d)
{
	eg_magic_decide(prev, have, (const __u8 *)bytes, n, mbit,
			EG_MAGIC_HIGH_MBIT, d);
}

static void test_classify(void)
{
	CHECK_EQ_U(eg_magic_classify((const __u8 *)"%PDF-1.7\n", 9), EG_MAGIC_PDF);
	CHECK_EQ_U(eg_magic_classify((const __u8 *)"\x89PNG\r\n\x1a\nrest", 12),
		   EG_MAGIC_PNG);
	CHECK_EQ_U(eg_magic_classify((const __u8 *)"\xff\xd8\xff\xe0\x00\x10JF", 8),
		   EG_MAGIC_JPEG);
	CHECK_EQ_U(eg_magic_classify((const __u8 *)"PK\x03\x04\x14\x00\x00\x00", 8),
		   EG_MAGIC_ZIP);
	CHECK_EQ_U(eg_magic_classify((const __u8 *)"\x7f" "ELFxxxx", 8), EG_MAGIC_ELF);
	CHECK_EQ_U(eg_magic_classify((const __u8 *)"GIF89a..", 8), EG_MAGIC_GIF);
	CHECK_EQ_U(eg_magic_classify((const __u8 *)"\x1f\x8b\x08\x00xxxx", 8),
		   EG_MAGIC_GZIP);
	CHECK_EQ_U(eg_magic_classify((const __u8 *)"abc", 3), EG_MAGIC_NONE);
	CHECK_EQ_U(eg_magic_classify((const __u8 *)"abcdefgh", 8), EG_MAGIC_UNKNOWN);
}

static void test_flips(void)
{
	struct eg_magic_decision d;
	char hi[16];

	memset(hi, 0x5a, sizeof(hi));
	decide(EG_MAGIC_PDF, 1, hi, 16, 7900, &d);
	CHECK(d.flip, "pdf to high-entropy unknown flips");
	CHECK_EQ_U(d.now, EG_MAGIC_UNKNOWN);
	CHECK(d.update, "cache stores unknown");
	CHECK_EQ_U(d.new_type, EG_MAGIC_UNKNOWN);

	decide(EG_MAGIC_PDF, 1, "\0\0\0\0\0\0\0\0", 8, 0, &d);
	CHECK(!d.flip, "low-entropy unknown is not a flip");
	CHECK(!d.update, "zeros do not erase the remembered type");

	decide(EG_MAGIC_PDF, 1, "%PDF-1.7\n", 9, 4000, &d);
	CHECK(!d.flip, "same type is not a flip");
	CHECK_EQ_U(d.new_type, EG_MAGIC_PDF);

	decide(EG_MAGIC_PDF, 1, "PK\x03\x04\x00\x00\x00\x00", 8, 7000, &d);
	CHECK(d.flip, "pdf to zip is a type flip");
	CHECK_EQ_U(d.now, EG_MAGIC_ZIP);

	decide(EG_MAGIC_NONE, 0, hi, 16, 7900, &d);
	CHECK(!d.flip, "first sight of ciphertext is not a flip");
	CHECK(d.update, "first high-entropy sample is remembered");

	decide(EG_MAGIC_UNKNOWN, 1, "%PDF-1.7.", 9, 4000, &d);
	CHECK(!d.flip, "unknown to pdf is not a flip");

	decide(EG_MAGIC_PDF, 1, "PK\x03\x04", 4, 7900, &d);
	CHECK(!d.flip, "shorter than 8 bytes does not update magic");
	CHECK(!d.update, "short header leaves the cache");
}

int main(void)
{
	test_classify();
	test_flips();
	return check_finish("test_magic");
}
