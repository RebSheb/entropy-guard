/* SPDX-License-Identifier: Dual BSD/GPL
 *
 * Tiny assert helpers for the foundation suite. No extra test framework.
 */

#ifndef ENTROPY_GUARD_TESTS_CHECK_H
#define ENTROPY_GUARD_TESTS_CHECK_H

#include <stdio.h>

static int g_failures;

#define CHECK(cond, fmt, ...)                                                 \
	do {                                                                  \
		if (!(cond)) {                                                \
			fprintf(stderr, "FAIL %s:%d: " fmt "\n", __FILE__,    \
				__LINE__, ##__VA_ARGS__);                     \
			g_failures++;                                         \
		}                                                             \
	} while (0)

#define CHECK_EQ_U(got, expect)                                               \
	CHECK((unsigned long long)(got) == (unsigned long long)(expect),      \
	      "%s=%llu expected %s=%llu", #got, (unsigned long long)(got),    \
	      #expect, (unsigned long long)(expect))

static inline int check_finish(const char *name)
{
	if (g_failures) {
		fprintf(stderr, "%s: %d failure(s)\n", name, g_failures);
		return 1;
	}
	printf("%s: ok\n", name);
	return 0;
}

#endif /* ENTROPY_GUARD_TESTS_CHECK_H */
