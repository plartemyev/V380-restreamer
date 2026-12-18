/* SPDX-License-Identifier: GPL-2.0-only */

/* Crypto primitives for the V380 protocol (PLAN.md section 9): AES-128-ECB
 * through libcrypto EVP (no padding; the protocol uses fixed 16-byte blocks),
 * the per-stream media decryptor, cryptographically strong random bytes, and
 * unbiased bounded random values. No custom AES is implemented here. */

#ifndef V380_CRYPTO_H
#define V380_CRYPTO_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

/* Media key derivation (docs/PROTOCOL.md section 7): ticket LE32 || fixed
 * 64-bit constant || fixed 32-bit constant. */
#define V380_CRYPTO_MEDIA_KEY_LEN 16
/* Media payload layout: 64 encrypted bytes followed by 16 plaintext bytes,
 * repeated, starting after the 16-byte media header. */
#define V380_CRYPTO_MEDIA_BLOCK 64
#define V380_CRYPTO_MEDIA_STRIDE 80

typedef enum {
    V380_CRYPTO_OK = 0,
    V380_CRYPTO_E_PARAM,
    V380_CRYPTO_E_LIB,
    V380_CRYPTO_E_STATE /* operation before a key was set */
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

/* Secret wiping via OpenSSL OPENSSL_cleanse() (no C23 libc symbol needed). */
void v380_crypto_zero(void *p, size_t n);

/* Builds the 16-byte media key from the auth ticket returned by cmd 1168
 * (docs/PROTOCOL.md section 7). The key is secret camera material: zeroize
 * *out after handing it to v380_crypto_ecb_set_key(). */
[[nodiscard]] v380_crypto_err v380_crypto_media_key(uint32_t ticket,
                                                   uint8_t out[16]);

/* Reusable AES-128-ECB decryptor for the media path (PLAN.md section 9).
 * One context is created per configured stream during initialization and
 * reused for every frame; v380_crypto_ecb_set_key() re-keys it after each
 * media login without reallocating. Media data is not secret, but the
 * context holds key material and is zeroized by v380_crypto_ecb_free(). */
typedef struct v380_crypto_ecb v380_crypto_ecb;

/* Allocates and initializes the context. Startup-only allocation (rule 3);
 * returns NULL on failure. */
[[nodiscard]] v380_crypto_ecb *v380_crypto_ecb_new(void);

void v380_crypto_ecb_free(v380_crypto_ecb *ecb);

/* Re-initializes the context for decryption with key. */
[[nodiscard]] v380_crypto_err v380_crypto_ecb_set_key(v380_crypto_ecb *ecb,
                                                      const uint8_t key[16]);

/* Decrypts a media payload in place: for every complete 80-byte group it
 * decrypts the first 64 bytes and leaves the following 16 bytes untouched
 * (docs/PROTOCOL.md section 7). A trailing partial group is left unchanged;
 * len may be at most 8 MiB (the assembled-frame cap). The context must have
 * a key set. */
[[nodiscard]] v380_crypto_err v380_crypto_ecb_decrypt_strided(
    v380_crypto_ecb *ecb, uint8_t *buf, size_t len);

/* Decrypts one contiguous run of complete 16-byte blocks in place, without
 * the video stride: the form audio uses (docs/PROTOCOL.md section 8.2). len
 * must be a positive multiple of 16 and at most 4096; the context must have
 * a key set. A trailing partial block is the caller's to drop. */
[[nodiscard]] v380_crypto_err v380_crypto_ecb_decrypt(v380_crypto_ecb *ecb,
                                                      uint8_t *buf, size_t len);

#endif /* V380_CRYPTO_H */
