/* SPDX-License-Identifier: GPL-2.0-only */

/* Shared low-level helpers (PLAN.md sections 5.2 and 7): checked length
 * arithmetic and base64. The backend selection below is the single
 * reviewed conditional-compilation directive of the service (section
 * 16.1 rule 8): C23 <stdckdint.h> where the toolchain provides it, the
 * equivalent compiler builtins otherwise. */

#ifndef V380_UTIL_H
#define V380_UTIL_H

#include "v380/assert.h"

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#if __has_include(<stdckdint.h>)
#include <stdckdint.h>
/* Checked size_t addition: stores a + b in *out and returns true, or
 * returns false when the sum does not fit (*out is then unspecified and
 * must not be read). */
static inline bool v380_util_size_add(size_t a, size_t b, size_t *out)
{
    if (!V380_ASSERT(out != NULL)) {
        return false;
    }
    return !ckd_add(out, a, b);
}

#else
/* Compiler-builtin backend for toolchains without <stdckdint.h>. */
static inline bool v380_util_size_add(size_t a, size_t b, size_t *out)
{
    if (!V380_ASSERT(out != NULL)) {
        return false;
    }
    return !__builtin_add_overflow(a, b, out);
}
#endif

/* Largest base64 input; the 4/3 expansion then always fits the 1024-byte
 * buffers the RTSP module uses. */
#define V380_UTIL_BASE64_SRC_MAX 768u

/* RFC 4648 base64, standard alphabet with padding, on one line. Returns
 * false (nothing written) when the input is too large or the output does
 * not fit; *out_len receives the text length. */
[[nodiscard]] bool v380_util_base64(const uint8_t *src, size_t len, char *out,
                                    size_t cap, size_t *out_len);

#endif /* V380_UTIL_H */
