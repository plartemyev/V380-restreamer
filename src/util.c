/* SPDX-License-Identifier: GPL-2.0-only */

/* Shared low-level helpers (PLAN.md sections 5.2 and 7). */

#include "v380/util.h"

#include <string.h>

static const char v380_util_b64_alphabet[] =
    "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

bool v380_util_base64(const uint8_t *src, size_t len, char *out, size_t cap,
                      size_t *out_len)
{
    if (!V380_ASSERT((src != NULL) || (len == 0u)) ||
        !V380_ASSERT(out != NULL) || !V380_ASSERT(out_len != NULL) ||
        !V380_ASSERT(len <= V380_UTIL_BASE64_SRC_MAX)) {
        return false;
    }
    /* Four output characters per three input bytes; the input cap keeps
     * the product far below any overflow, so a plain multiply is safe. */
    size_t need = ((len + 2u) / 3u) * 4u;
    if (!V380_ASSERT((need >= len) && (need <= 1024u)) || (need > cap)) {
        return false;
    }
    size_t o = 0;
    for (size_t i = 0; i < len; i += 3u) {
        size_t rem = len - i;
        uint32_t v = (uint32_t)src[i] << 16u;
        if (rem > 1u) {
            v |= (uint32_t)src[i + 1u] << 8u;
        }
        if (rem > 2u) {
            v |= (uint32_t)src[i + 2u];
        }
        out[o] = v380_util_b64_alphabet[(v >> 18u) & 0x3fu];
        out[o + 1u] = v380_util_b64_alphabet[(v >> 12u) & 0x3fu];
        out[o + 2u] =
            (rem > 1u) ? v380_util_b64_alphabet[(v >> 6u) & 0x3fu] : '=';
        out[o + 3u] = (rem > 2u) ? v380_util_b64_alphabet[v & 0x3fu] : '=';
        o += 4u;
    }
    *out_len = o;
    return true;
}
