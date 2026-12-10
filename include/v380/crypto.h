/* SPDX-License-Identifier: GPL-2.0-only */

/* Crypto primitives for the V380 protocol (PLAN.md section 9): AES-128-ECB
 * through libcrypto EVP (no padding; the protocol uses fixed 16-byte blocks),
 * cryptographically strong random bytes, and unbiased bounded random values.
 * No custom AES is implemented here. */

#ifndef V380_CRYPTO_H
#define V380_CRYPTO_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

typedef enum {
    V380_CRYPTO_OK = 0,
    V380_CRYPTO_E_PARAM,
    V380_CRYPTO_E_LIB
} v380_crypto_err;

/* RAND_bytes wrapper. len must be positive and at most 4096. */
[[nodiscard]] v380_crypto_err v380_crypto_rand_bytes(uint8_t *buf, size_t len);

/* Uniform value in 0..bound-1 via rejection sampling (no modulo bias).
 * bound must be in 2..256. */
[[nodiscard]] v380_crypto_err v380_crypto_rand_below(uint32_t bound,
                                                     uint32_t *out);

/* Fills out with len ASCII characters from [A-Za-z0-9]. len must be in
 * 1..64. The output is not NUL-terminated. */
[[nodiscard]] v380_crypto_err v380_crypto_rand_alnum(char *out, size_t len);

/* AES-128-ECB, no padding: len must be a positive multiple of 16 and at
 * most 4096 (the protocol moves 48-byte password blocks; media blocks are
 * 64 bytes). in and out must not overlap. */
[[nodiscard]] v380_crypto_err v380_crypto_aes128_ecb_encrypt(
    const uint8_t key[16], const uint8_t *in, size_t len, uint8_t *out);
[[nodiscard]] v380_crypto_err v380_crypto_aes128_ecb_decrypt(
    const uint8_t key[16], const uint8_t *in, size_t len, uint8_t *out);

/* Secret wiping (C23 memset_explicit). */
void v380_crypto_zero(void *p, size_t n);

#endif /* V380_CRYPTO_H */
