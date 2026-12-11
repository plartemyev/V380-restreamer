/* SPDX-License-Identifier: GPL-2.0-only */

/* Little-endian fixed-width field access for the V380 wire format
 * (docs/PROTOCOL.md: "All multi-byte integers are little-endian"). Pure
 * functions over explicit buffers; no assertions because there is no
 * meaningful Boolean precondition beyond the caller's bounds checks. All
 * arithmetic is unsigned (shift counts included). */

#ifndef V380_ENDIAN_H
#define V380_ENDIAN_H

#include <stdint.h>

static inline uint16_t v380_rd_le16(const uint8_t *p)
{
    return (uint16_t)((uint32_t)p[0] | ((uint32_t)p[1] << 8u));
}

static inline uint32_t v380_rd_le32(const uint8_t *p)
{
    return ((uint32_t)p[0]) | ((uint32_t)p[1] << 8u) |
           ((uint32_t)p[2] << 16u) | ((uint32_t)p[3] << 24u);
}

static inline uint64_t v380_rd_le64(const uint8_t *p)
{
    return (uint64_t)v380_rd_le32(p) | ((uint64_t)v380_rd_le32(p + 4) << 32u);
}

static inline void v380_wr_le16(uint8_t *p, uint16_t v)
{
    p[0] = (uint8_t)(v & 0xffu);
    p[1] = (uint8_t)(((uint32_t)v >> 8u) & 0xffu);
}

static inline void v380_wr_le32(uint8_t *p, uint32_t v)
{
    p[0] = (uint8_t)(v & 0xffu);
    p[1] = (uint8_t)((v >> 8u) & 0xffu);
    p[2] = (uint8_t)((v >> 16u) & 0xffu);
    p[3] = (uint8_t)((v >> 24u) & 0xffu);
}

static inline void v380_wr_le64(uint8_t *p, uint64_t v)
{
    p[0] = (uint8_t)(v & 0xffu);
    p[1] = (uint8_t)((v >> 8u) & 0xffu);
    p[2] = (uint8_t)((v >> 16u) & 0xffu);
    p[3] = (uint8_t)((v >> 24u) & 0xffu);
    p[4] = (uint8_t)((v >> 32u) & 0xffu);
    p[5] = (uint8_t)((v >> 40u) & 0xffu);
    p[6] = (uint8_t)((v >> 48u) & 0xffu);
    p[7] = (uint8_t)((v >> 56u) & 0xffu);
}

#endif /* V380_ENDIAN_H */
