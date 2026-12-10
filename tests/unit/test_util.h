/* SPDX-License-Identifier: GPL-2.0-only */

/* Minimal in-tree test harness for unit tests (PLAN.md section 17).
 * Harness code is exempt from the Power-of-Ten service rules; each check
 * failing aborts the current case with return code 1. */

#ifndef TEST_UTIL_H
#define TEST_UTIL_H

#include <stdio.h>

static int t_cases = 0;
static int t_failed = 0;

#define RUN(name)                                 \
    do {                                          \
        t_cases++;                                \
        if ((name)() == 0) {                      \
            printf("ok   %s\n", #name);           \
        } else {                                  \
            printf("FAIL %s\n", #name);           \
            t_failed++;                           \
        }                                         \
    } while (0)

#define CHECK(cond)                                                            \
    do {                                                                       \
        if (!(cond)) {                                                         \
            fprintf(stderr, "  %s:%d: CHECK failed: %s\n", __FILE__, __LINE__, \
                    #cond);                                                    \
            return 1;                                                          \
        }                                                                      \
    } while (0)

/* The same check for helper functions that return void. It counts as a
 * failure of the running test: the caller continues, but the run fails. */
#define CHECKV(cond)                                                           \
    do {                                                                       \
        if (!(cond)) {                                                         \
            fprintf(stderr, "  %s:%d: CHECK failed: %s\n", __FILE__, __LINE__, \
                    #cond);                                                    \
            t_failed++;                                                        \
            return;                                                            \
        }                                                                      \
    } while (0)

static int test_report(void)
{
    printf("%d/%d test cases passed\n", t_cases - t_failed, t_cases);
    return (t_failed == 0) ? 0 : 1;
}

#endif /* TEST_UTIL_H */
