/* SPDX-License-Identifier: Dual BSD/GPL
 *
 * File-type guess from the first bytes of a buffer the Shannon path
 * already copied. No extra read. Shared by the probe and userspace tests.
 *
 * A flip is a previously recognised type becoming a different recognised
 * type, or becoming unknown while the sample is high-entropy. A low-entropy
 * unknown (zeros, plain text) does not flip and does not erase the cache.
 */

#ifndef ENTROPY_GUARD_MAGIC_H
#define ENTROPY_GUARD_MAGIC_H

#include "entropy.h"

#ifndef __always_inline
#define __always_inline inline __attribute__((always_inline))
#endif

#define EG_MAGIC_MIN_LEN 8
#define EG_MAGIC_HDR_LEN 16
#define EG_MAGIC_HIGH_MBIT 7000 /* 7.000 bits/byte: ciphertext-like unknown */

enum eg_magic {
	EG_MAGIC_NONE = 0, /* too short, or not a header sample */
	EG_MAGIC_UNKNOWN = 1,
	EG_MAGIC_PDF = 2,
	EG_MAGIC_JPEG = 3,
	EG_MAGIC_PNG = 4,
	EG_MAGIC_GIF = 5,
	EG_MAGIC_ZIP = 6, /* zip, and Office Open XML / odt / jar */
	EG_MAGIC_ELF = 7,
	EG_MAGIC_GZIP = 8,
	EG_MAGIC_OLE = 9, /* legacy Office compound document */
	EG_MAGIC_RAR = 10,
	EG_MAGIC_7Z = 11,
	EG_MAGIC_XZ = 12,
	EG_MAGIC_BZ2 = 13,
	EG_MAGIC_SQLITE = 14,
	EG_MAGIC_PE = 15,
	EG_MAGIC_RIFF = 16, /* WAV / AVI / WEBP */
	EG_MAGIC_MP4 = 17,
	EG_MAGIC_OGG = 18,
};

struct eg_magic_decision {
	__u8 now;
	__u8 flip;
	__u8 update; /* 1: write new_type into the per-inode cache */
	__u8 new_type;
};

static __always_inline int eg_magic_recognised(__u8 t)
{
	return t >= EG_MAGIC_PDF;
}

static __always_inline const char *eg_magic_name(__u8 t)
{
	switch (t) {
	case EG_MAGIC_NONE:
		return "none";
	case EG_MAGIC_UNKNOWN:
		return "unknown";
	case EG_MAGIC_PDF:
		return "pdf";
	case EG_MAGIC_JPEG:
		return "jpeg";
	case EG_MAGIC_PNG:
		return "png";
	case EG_MAGIC_GIF:
		return "gif";
	case EG_MAGIC_ZIP:
		return "zip";
	case EG_MAGIC_ELF:
		return "elf";
	case EG_MAGIC_GZIP:
		return "gzip";
	case EG_MAGIC_OLE:
		return "ole";
	case EG_MAGIC_RAR:
		return "rar";
	case EG_MAGIC_7Z:
		return "7z";
	case EG_MAGIC_XZ:
		return "xz";
	case EG_MAGIC_BZ2:
		return "bz2";
	case EG_MAGIC_SQLITE:
		return "sqlite";
	case EG_MAGIC_PE:
		return "pe";
	case EG_MAGIC_RIFF:
		return "riff";
	case EG_MAGIC_MP4:
		return "mp4";
	case EG_MAGIC_OGG:
		return "ogg";
	default:
		return "unknown";
	}
}

/* n is the number of header bytes available (use 8..16; more is ignored). */
static __always_inline __u8 eg_magic_classify(const __u8 *b, __u32 n)
{
	if (!b || n < 4)
		return EG_MAGIC_NONE;

	if (n >= 8 && b[0] == 0x89 && b[1] == 'P' && b[2] == 'N' && b[3] == 'G' &&
	    b[4] == 0x0d && b[5] == 0x0a && b[6] == 0x1a && b[7] == 0x0a)
		return EG_MAGIC_PNG;
	if (n >= 3 && b[0] == 0xff && b[1] == 0xd8 && b[2] == 0xff)
		return EG_MAGIC_JPEG;
	if (n >= 6 && b[0] == 'G' && b[1] == 'I' && b[2] == 'F' && b[3] == '8' &&
	    (b[4] == '7' || b[4] == '9') && b[5] == 'a')
		return EG_MAGIC_GIF;
	if (n >= 5 && b[0] == '%' && b[1] == 'P' && b[2] == 'D' && b[3] == 'F' &&
	    b[4] == '-')
		return EG_MAGIC_PDF;
	if (n >= 4 && b[0] == 0x7f && b[1] == 'E' && b[2] == 'L' && b[3] == 'F')
		return EG_MAGIC_ELF;
	if (n >= 4 && b[0] == 'P' && b[1] == 'K' &&
	    ((b[2] == 3 && b[3] == 4) || (b[2] == 5 && b[3] == 6) ||
	     (b[2] == 7 && b[3] == 8)))
		return EG_MAGIC_ZIP;
	if (n >= 2 && b[0] == 0x1f && b[1] == 0x8b)
		return EG_MAGIC_GZIP;
	if (n >= 8 && b[0] == 0xd0 && b[1] == 0xcf && b[2] == 0x11 &&
	    b[3] == 0xe0 && b[4] == 0xa1 && b[5] == 0xb1 && b[6] == 0x1a &&
	    b[7] == 0xe1)
		return EG_MAGIC_OLE;
	if (n >= 6 && b[0] == 'R' && b[1] == 'a' && b[2] == 'r' && b[3] == '!' &&
	    b[4] == 0x1a && b[5] == 0x07)
		return EG_MAGIC_RAR;
	if (n >= 6 && b[0] == 0x37 && b[1] == 0x7a && b[2] == 0xbc &&
	    b[3] == 0xaf && b[4] == 0x27 && b[5] == 0x1c)
		return EG_MAGIC_7Z;
	if (n >= 6 && b[0] == 0xfd && b[1] == '7' && b[2] == 'z' && b[3] == 'X' &&
	    b[4] == 'Z' && b[5] == 0x00)
		return EG_MAGIC_XZ;
	if (n >= 3 && b[0] == 'B' && b[1] == 'Z' && b[2] == 'h')
		return EG_MAGIC_BZ2;
	if (n >= 16 && b[0] == 'S' && b[1] == 'Q' && b[2] == 'L' && b[3] == 'i' &&
	    b[4] == 't' && b[5] == 'e' && b[6] == ' ' && b[7] == 'f' &&
	    b[8] == 'o' && b[9] == 'r' && b[10] == 'm' && b[11] == 'a' &&
	    b[12] == 't' && b[13] == ' ' && b[14] == '3' && b[15] == 0x00)
		return EG_MAGIC_SQLITE;
	if (n >= 8 && b[0] == 'R' && b[1] == 'I' && b[2] == 'F' && b[3] == 'F')
		return EG_MAGIC_RIFF;
	if (n >= 8 && b[4] == 'f' && b[5] == 't' && b[6] == 'y' && b[7] == 'p')
		return EG_MAGIC_MP4;
	if (n >= 4 && b[0] == 'O' && b[1] == 'g' && b[2] == 'g' && b[3] == 'S')
		return EG_MAGIC_OGG;
	if (n >= 2 && b[0] == 'M' && b[1] == 'Z')
		return EG_MAGIC_PE;
	return EG_MAGIC_UNKNOWN;
}

/*
 * prev/have describe the per-inode cache. n < EG_MAGIC_MIN_LEN leaves the
 * cache alone (truncate-to-a-few-bytes is not a type change).
 */
static __always_inline void eg_magic_decide(__u8 prev, int have, const __u8 *b,
					   __u32 n, __u16 mbit, __u16 high_mbit,
					   struct eg_magic_decision *d)
{
	__u8 now;
	__u32 hn;

	if (!d)
		return;
	d->now = EG_MAGIC_NONE;
	d->flip = 0;
	d->update = 0;
	d->new_type = prev;

	if (!b || n < EG_MAGIC_MIN_LEN)
		return;

	hn = n > EG_MAGIC_HDR_LEN ? EG_MAGIC_HDR_LEN : n;
	now = eg_magic_classify(b, hn);
	d->now = now;
	if (now == EG_MAGIC_NONE)
		return;

	if (eg_magic_recognised(now)) {
		d->update = 1;
		d->new_type = now;
		if (have && eg_magic_recognised(prev) && prev != now)
			d->flip = 1;
		return;
	}

	/* Unknown. Only a high-entropy sample is a ciphertext-like flip. */
	if (high_mbit && mbit >= high_mbit) {
		d->update = 1;
		d->new_type = EG_MAGIC_UNKNOWN;
		if (have && eg_magic_recognised(prev))
			d->flip = 1;
	}
}

#endif /* ENTROPY_GUARD_MAGIC_H */
