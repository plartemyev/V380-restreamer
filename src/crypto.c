/* SPDX-License-Identifier: GPL-2.0-only */

/* AES-128-ECB and random primitives through libcrypto EVP (PLAN.md section
 * 9). Every loop is bounded by an explicit draw cap (rule 2); buffers are
 * small fixed constants, so there is no dynamic allocation anywhere
 * (rule 3). */

#include "v380/crypto.h"
#include "v380/assert.h"

#include <limits.h>
#include <openssl/evp.h>
#include <openssl/rand.h>
#include <string.h>

#define V380_CRYPTO_LEN_MAX 4096
#define V380_CRYPTO_BLOCK 16
/* Rejection sampling caps: the acceptance ratio is at least 62/256 for the
 * alphabet (worst case), so 1024 draws can only fail if the RNG is broken. */
#define V380_CRYPTO_MAX_DRAWS 1024
#define V380_CRYPTO_ALPHABET_LEN 62

static const char v380_crypto_alphabet[V380_CRYPTO_ALPHABET_LEN + 1] =
    "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789";

void v380_crypto_zero(void *p, size_t n)
{
    if (!V380_ASSERT(p != NULL) || !V380_ASSERT(n > 0)) {
        return;
    }
    (void)memset_explicit(p, 0, n);
}

v380_crypto_err v380_crypto_rand_bytes(uint8_t *buf, size_t len)
{
    if (!V380_ASSERT(buf != NULL) || !V380_ASSERT((len > 0) &&
                                                  (len <= V380_CRYPTO_LEN_MAX))) {
        return V380_CRYPTO_E_PARAM;
    }
    if (len > (size_t)INT_MAX) {
        return V380_CRYPTO_E_PARAM;
    }
    if (RAND_bytes(buf, (int)len) != 1) {
        return V380_CRYPTO_E_LIB;
    }
    return V380_CRYPTO_OK;
}

v380_crypto_err v380_crypto_rand_below(uint32_t bound, uint32_t *out)
{
    if (!V380_ASSERT(out != NULL) || !V380_ASSERT((bound >= 2) &&
                                                  (bound <= 256))) {
        return V380_CRYPTO_E_PARAM;
    }
    /* limit = largest multiple of bound in 0..256; values below it map to
     * uniform residues, values at or above it are redrawn. A 32-bit limit
     * is required: for bounds dividing 256 (2, 4, ..., 256) the value is
     * exactly 256, which would truncate to 0 in a uint8_t and reject every
     * draw. */
    uint32_t limit = 256u - (256u % bound);
    for (unsigned draw = 0; draw < V380_CRYPTO_MAX_DRAWS; draw++) {
        uint8_t b = 0;
        if (v380_crypto_rand_bytes(&b, 1) != V380_CRYPTO_OK) {
            return V380_CRYPTO_E_LIB;
        }
        if ((uint32_t)b < limit) {
            *out = (uint32_t)b % bound;
            return V380_CRYPTO_OK;
        }
    }
    return V380_CRYPTO_E_LIB; /* statistically unreachable (rule 2 bailout) */
}

v380_crypto_err v380_crypto_rand_alnum(char *out, size_t len)
{
    if (!V380_ASSERT(out != NULL) ||
        !V380_ASSERT((len >= 1) && (len <= 64))) {
        return V380_CRYPTO_E_PARAM;
    }
    uint32_t idx = 0;
    size_t filled = 0;
    while (filled < len) {
        if (v380_crypto_rand_below(V380_CRYPTO_ALPHABET_LEN, &idx) !=
            V380_CRYPTO_OK) {
            return V380_CRYPTO_E_LIB;
        }
        if (!V380_ASSERT((size_t)idx < V380_CRYPTO_ALPHABET_LEN)) {
            return V380_CRYPTO_E_LIB;
        }
        out[filled] = v380_crypto_alphabet[idx];
        filled++;
    }
    return V380_CRYPTO_OK;
}

/* Shared EVP path for both directions; padding is disabled because the
 * protocol operates on fixed 16-byte-aligned blocks (48-byte password
 * envelope, 64-byte media blocks). The per-call EVP context allocation is a
 * documented rule 3 exception for the one-shot envelope; the M3 media path
 * must own and reuse a context (PLAN.md sections 9 and 10.1). */
static v380_crypto_err aes128_ecb(const uint8_t key[16], const uint8_t *in,
                                  size_t len, uint8_t *out, bool encrypt)
{
    if (!V380_ASSERT(key != NULL) || !V380_ASSERT(in != NULL) ||
        !V380_ASSERT(out != NULL)) {
        return V380_CRYPTO_E_PARAM;
    }
    if ((len == 0) || ((len % V380_CRYPTO_BLOCK) != 0) ||
        (len > V380_CRYPTO_LEN_MAX) || (len > (size_t)INT_MAX)) {
        return V380_CRYPTO_E_PARAM;
    }
    EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
    if (ctx == NULL) {
        return V380_CRYPTO_E_LIB;
    }
    bool ok = EVP_CipherInit_ex(ctx, EVP_aes_128_ecb(), NULL, key, NULL,
                                encrypt ? 1 : 0) == 1;
    ok = ok && (EVP_CIPHER_CTX_set_padding(ctx, 0) == 1);
    int out_len = 0;
    ok = ok && (EVP_CipherUpdate(ctx, out, &out_len, in, (int)len) == 1);
    ok = ok && (out_len == (int)len);
    int final_len = 0;
    ok = ok && (EVP_CipherFinal_ex(ctx, out + out_len, &final_len) == 1);
    ok = ok && (final_len == 0);
    EVP_CIPHER_CTX_free(ctx);
    return ok ? V380_CRYPTO_OK : V380_CRYPTO_E_LIB;
}

v380_crypto_err v380_crypto_aes128_ecb_encrypt(const uint8_t key[16],
                                               const uint8_t *in, size_t len,
                                               uint8_t *out)
{
    return aes128_ecb(key, in, len, out, true);
}

v380_crypto_err v380_crypto_aes128_ecb_decrypt(const uint8_t key[16],
                                               const uint8_t *in, size_t len,
                                               uint8_t *out)
{
    return aes128_ecb(key, in, len, out, false);
}
