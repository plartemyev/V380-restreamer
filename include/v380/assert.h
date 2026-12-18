/* SPDX-License-Identifier: GPL-2.0-only */

/* Invariant assertion facility (V380_ASSERT is for program invariants only).
 *
 * V380_ASSERT(cond) is side-effect free: on failure it logs file, line and
 * the condition text, and evaluates to false so the enclosing function can
 * return an error to its caller. Never use it in expressions whose value is
 * needed for anything but the recovery decision. A build compiled with
 * -DV380_ASSERT_ABORT (debug/fuzz) aborts after logging instead of returning
 * false. */

#ifndef V380_ASSERT_H
#define V380_ASSERT_H

#include <stdbool.h>

#define V380_ASSERT(cond) \
    ((cond) ? true : (v380_assert_fail(__FILE__, __LINE__, #cond), false))

/* Not [[nodiscard]]: the V380_ASSERT macro deliberately discards the return
 * value (it only exists so the macro can evaluate to false). */
bool v380_assert_fail(const char *file, int line, const char *cond);

#endif /* V380_ASSERT_H */
