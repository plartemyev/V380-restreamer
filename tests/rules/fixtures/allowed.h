/* SPDX-License-Identifier: GPL-2.0-only */
/* A clean header: the standard guard, the reviewed macros and the one
 * listed conditional. */
#ifndef ALLOWED_H
#define ALLOWED_H
#define LIMIT (8 * 2)
#define V380_PRINTF_FMT(a, b) __attribute__((format(printf, a, b)))
#define V380_ASSERT(c) ((c) ? 1 : fail(#c))
#include <stddef.h>
#if defined(X)
#define MODE 1
#else
#define MODE 2
#endif
#endif /* ALLOWED_H */
