/* SPDX-License-Identifier: GPL-2.0-only */

/* AES-128-ECB and random primitives through libcrypto EVP (PLAN.md section
 * 9). Every loop is bounded by an explicit draw cap (rule 2); buffers are
 * small fixed constants, so there is no dynamic allocation anywhere
 * (rule 3) except the startup-created media contexts. */

#include "v380/crypto.h"
#include "v380/assert.h"
#include "v380/endian.h"

#include <limits.h>
#include <openssl/crypto.h>
#include <openssl/evp.h>
#include <openssl/rand.h>
#include <stdlib.h>
#include <string.h>

#define V380_CRYPTO_LEN_MAX 4096
#define V380_CRYPTO_BLOCK 16
/* Rejection sampling caps: the acceptance ratio is at least 62/256 for the
 * alphabet (worst case), so 1024 draws can only fail if the RNG is broken. */
#define V380_CRYPTO_MAX_DRAWS 1024
#define V380_CRYPTO_ALPHABET_LEN 62
/* Media payload cap: the assembled-frame limit from PLAN.md section 13.3. */
#define V380_CRYPTO_MEDIA_MAX ((size_t)8u * 1024u * 1024u)
/* Strided decryption batches: 64 groups of 64 encrypted bytes are gathered
 * into a 4 KiB scratch buffer per EVP_CipherUpdate call. */
#define V380_CRYPTO_MEDIA_BATCH 64u
#define V380_CRYPTO_MEDIA_BATCH_BYTES \
    ((size_t)V380_CRYPTO_MEDIA_BATCH * (size_t)V380_CRYPTO_MEDIA_BLOCK)
#define V380_CRYPTO_MEDIA_MAX_BATCHES                                    \
    (((size_t)V380_CRYPTO_MEDIA_MAX / (size_t)V380_CRYPTO_MEDIA_STRIDE / \
      (size_t)V380_CRYPTO_MEDIA_BATCH) +                                 \
     1u)

/* One reused EVP context and its strided-decryption scratch buffer per
 * configured stream (PLAN.md section 9). */
struct v380_crypto_ecb {
    EVP_CIPHER_CTX *ctx;
    uint8_t scratch[V380_CRYPTO_MEDIA_BATCH_BYTES];
    bool keyed;
};

static const char v380_crypto_alphabet[V380_CRYPTO_ALPHABET_LEN + 1] =
    "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789";

void v380_crypto_zero(void *p, size_t n)
{
    if (!V380_ASSERT(p != NULL) || !V380_ASSERT(n > 0)) {
        return;
    }
    (void)OPENSSL_cleanse(p, n);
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
 * documented rule 3 exception for the one-shot envelope; the media path owns
 * one context per stream (v380_crypto_ecb, PLAN.md sections 9 and 10.1). */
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

v380_crypto_err v380_crypto_media_key(uint32_t ticket, uint8_t out[16])
{
    if (!V380_ASSERT(out != NULL)) {
        return V380_CRYPTO_E_PARAM;
    }
    /* docs/PROTOCOL.md section 7: LE32 ticket, LE64 constant, LE32
     * constant. */
    v380_wr_le32(out, ticket);
    v380_wr_le64(out + 4u, UINT64_C(0x618123462c14795c));
    v380_wr_le32(out + 12u, UINT32_C(0x82800df0));
    return V380_CRYPTO_OK;
}

v380_crypto_ecb *v380_crypto_ecb_new(void)
{
    v380_crypto_ecb *ecb = calloc(1, sizeof(*ecb));
    if (ecb == NULL) {
        return NULL;
    }
    ecb->ctx = EVP_CIPHER_CTX_new();
    if (ecb->ctx == NULL) {
        free(ecb);
        return NULL;
    }
    if ((EVP_CipherInit_ex(ecb->ctx, EVP_aes_128_ecb(), NULL, NULL, NULL, 0) !=
         1) ||
        (EVP_CIPHER_CTX_set_padding(ecb->ctx, 0) != 1)) {
        EVP_CIPHER_CTX_free(ecb->ctx);
        free(ecb);
        return NULL;
    }
    return ecb;
}

void v380_crypto_ecb_free(v380_crypto_ecb *ecb)
{
    if (ecb == NULL) {
        return;
    }
    if (ecb->ctx != NULL) {
        EVP_CIPHER_CTX_free(ecb->ctx);
    }
    v380_crypto_zero(ecb, sizeof(*ecb));
    free(ecb);
}

v380_crypto_err v380_crypto_ecb_set_key(v380_crypto_ecb *ecb,
                                        const uint8_t key[16])
{
    if (!V380_ASSERT(ecb != NULL) || !V380_ASSERT(key != NULL)) {
        return V380_CRYPTO_E_PARAM;
    }
    if (!V380_ASSERT(ecb->ctx != NULL)) {
        return V380_CRYPTO_E_LIB;
    }
    /* Re-initializing with cipher NULL keeps the EVP context allocated
     * (rule 3) and only replaces the key. */
    if (EVP_CipherInit_ex(ecb->ctx, NULL, NULL, key, NULL, 0) != 1) {
        ecb->keyed = false;
        return V380_CRYPTO_E_LIB;
    }
    ecb->keyed = true;
    return V380_CRYPTO_OK;
}

/* Decrypts one contiguous run of complete 16-byte blocks in place (at most
 * one batch, so the int length conversion is bounded). */
static v380_crypto_err decrypt_blocks(v380_crypto_ecb *ecb, uint8_t *buf,
                                      size_t len)
{
    if (!V380_ASSERT(ecb != NULL) || !V380_ASSERT(buf != NULL) ||
        !V380_ASSERT(len > 0)) {
        return V380_CRYPTO_E_PARAM;
    }
    if (((len % (size_t)V380_CRYPTO_BLOCK) != 0u) ||
        (len > V380_CRYPTO_MEDIA_BATCH_BYTES)) {
        return V380_CRYPTO_E_PARAM;
    }
    int out_len = 0;
    if (EVP_CipherUpdate(ecb->ctx, buf, &out_len, buf, (int)len) != 1) {
        return V380_CRYPTO_E_LIB;
    }
    if (!V380_ASSERT(out_len == (int)len)) {
        return V380_CRYPTO_E_LIB;
    }
    return V380_CRYPTO_OK;
}

v380_crypto_err v380_crypto_ecb_decrypt_strided(v380_crypto_ecb *ecb,
                                                uint8_t *buf, size_t len)
{
    if (!V380_ASSERT(ecb != NULL) || !V380_ASSERT(buf != NULL) ||
        !V380_ASSERT(len <= V380_CRYPTO_MEDIA_MAX)) {
        return V380_CRYPTO_E_PARAM;
    }
    if (!ecb->keyed) {
        return V380_CRYPTO_E_STATE;
    }
    size_t groups = len / (size_t)V380_CRYPTO_MEDIA_STRIDE;
    if ((len % (size_t)V380_CRYPTO_MEDIA_STRIDE) >=
        (size_t)V380_CRYPTO_MEDIA_BLOCK) {
        groups++;
    }
    size_t done = 0;
    /* Each iteration handles at least one complete 80-byte group, so the
     * explicit cap makes the loop statically bounded (rule 2). */
    for (size_t iter = 0; groups > 0; iter++) {
        if (!V380_ASSERT(iter < V380_CRYPTO_MEDIA_MAX_BATCHES)) {
            return V380_CRYPTO_E_LIB;
        }
        size_t batch = (groups < (size_t)V380_CRYPTO_MEDIA_BATCH)
                           ? groups
                           : (size_t)V380_CRYPTO_MEDIA_BATCH;
        for (size_t i = 0; i < batch; i++) {
            (void)memcpy(ecb->scratch + (i * (size_t)V380_CRYPTO_MEDIA_BLOCK),
                         buf + ((done + i) *
                                (size_t)V380_CRYPTO_MEDIA_STRIDE),
                         (size_t)V380_CRYPTO_MEDIA_BLOCK);
        }
        v380_crypto_err rc = decrypt_blocks(
            ecb, ecb->scratch, batch * (size_t)V380_CRYPTO_MEDIA_BLOCK);
        if (rc != V380_CRYPTO_OK) {
            return rc;
        }
        for (size_t i = 0; i < batch; i++) {
            (void)memcpy(buf + ((done + i) *
                                (size_t)V380_CRYPTO_MEDIA_STRIDE),
                         ecb->scratch + (i * (size_t)V380_CRYPTO_MEDIA_BLOCK),
                         (size_t)V380_CRYPTO_MEDIA_BLOCK);
        }
        done += batch;
        groups -= batch;
    }
    return V380_CRYPTO_OK;
}

v380_crypto_err v380_crypto_ecb_decrypt(v380_crypto_ecb *ecb, uint8_t *buf,
                                        size_t len)
{
    if (!V380_ASSERT(ecb != NULL) || !V380_ASSERT(buf != NULL) ||
        !V380_ASSERT(len <= V380_CRYPTO_MEDIA_BATCH_BYTES)) {
        return V380_CRYPTO_E_PARAM;
    }
    if (!ecb->keyed) {
        return V380_CRYPTO_E_STATE;
    }
    return decrypt_blocks(ecb, buf, len);
}
