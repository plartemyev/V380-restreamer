/* SPDX-License-Identifier: GPL-2.0-only */

/* Crypto unit tests (PLAN.md sections 9, 17): the FIPS-197 AES-128
 * known-answer vector, parameter validation, and the random helpers. The
 * deterministic password-envelope vector lives in test_auth.c. */

#include "test_util.h"
#include "v380/crypto.h"

#include <stdio.h>
#include <string.h>

/* FIPS-197 appendix C.1: AES-128 single-block known answer. */
static const uint8_t kat_key[16] = { 0x00, 0x01, 0x02, 0x03, 0x04, 0x05,
                                     0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b,
                                     0x0c, 0x0d, 0x0e, 0x0f };
static const uint8_t kat_pt[16] = { 0x00, 0x11, 0x22, 0x33, 0x44, 0x55,
                                    0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb,
                                    0xcc, 0xdd, 0xee, 0xff };
static const uint8_t kat_ct[16] = { 0x69, 0xc4, 0xe0, 0xd8, 0x6a, 0x7b,
                                    0x04, 0x30, 0xd8, 0xcd, 0xb7, 0x80,
                                    0x70, 0xb4, 0xc5, 0x5a };

static int aes_kat(void)
{
    uint8_t out[16];
    uint8_t back[16];
    CHECK(v380_crypto_aes128_ecb_encrypt(kat_key, kat_pt, sizeof(kat_pt),
                                         out) == V380_CRYPTO_OK);
    CHECK(memcmp(out, kat_ct, sizeof(kat_ct)) == 0);
    CHECK(v380_crypto_aes128_ecb_decrypt(kat_key, out, sizeof(out), back) ==
          V380_CRYPTO_OK);
    CHECK(memcmp(back, kat_pt, sizeof(kat_pt)) == 0);

    /* Three aligned blocks: ECB is stateless, so block 2 must equal the
     * single-block result. */
    uint8_t pt48[48];
    uint8_t ct48[48];
    (void)memcpy(pt48, kat_pt, 16);
    (void)memcpy(pt48 + 16, kat_pt, 16);
    (void)memset(pt48 + 32, 0, 16);
    CHECK(v380_crypto_aes128_ecb_encrypt(kat_key, pt48, sizeof(pt48), ct48) ==
          V380_CRYPTO_OK);
    CHECK(memcmp(ct48, kat_ct, 16) == 0);
    CHECK(memcmp(ct48 + 16, kat_ct, 16) == 0);
    CHECK(memcmp(ct48 + 32, kat_ct, 16) != 0);
    return 0;
}

static int aes_params(void)
{
    uint8_t in[32];
    uint8_t out[32];
    uint8_t key[16];
    (void)memset(in, 0, sizeof(in));
    (void)memset(key, 0, sizeof(key));
    CHECK(v380_crypto_aes128_ecb_encrypt(key, in, 0, out) ==
          V380_CRYPTO_E_PARAM);
    CHECK(v380_crypto_aes128_ecb_encrypt(key, in, 15, out) ==
          V380_CRYPTO_E_PARAM);
    CHECK(v380_crypto_aes128_ecb_encrypt(key, in, 17, out) ==
          V380_CRYPTO_E_PARAM);
    CHECK(v380_crypto_aes128_ecb_encrypt(key, in, 4097, out) ==
          V380_CRYPTO_E_PARAM);
    CHECK(v380_crypto_aes128_ecb_encrypt(NULL, in, 16, out) ==
          V380_CRYPTO_E_PARAM);
    CHECK(v380_crypto_aes128_ecb_encrypt(key, NULL, 16, out) ==
          V380_CRYPTO_E_PARAM);
    CHECK(v380_crypto_aes128_ecb_encrypt(key, in, 16, NULL) ==
          V380_CRYPTO_E_PARAM);
    CHECK(v380_crypto_aes128_ecb_decrypt(key, in, 33, out) ==
          V380_CRYPTO_E_PARAM);
    /* The boundary value remains usable; out is caller-sized, so the
     * 4096-byte case needs full-size buffers. */
    static uint8_t big_in[4096];
    static uint8_t big_out[4096];
    (void)memset(big_in, 0x3c, sizeof(big_in));
    CHECK(v380_crypto_aes128_ecb_encrypt(key, big_in, sizeof(big_in),
                                         big_out) == V380_CRYPTO_OK);
    CHECK(v380_crypto_aes128_ecb_decrypt(key, big_out, sizeof(big_out),
                                         big_in) == V380_CRYPTO_OK);
    for (size_t i = 0; i < sizeof(big_in); i++) {
        CHECK(big_in[i] == 0x3c);
    }
    return 0;
}

static int rand_bytes_differs(void)
{
    uint8_t a[32];
    uint8_t b[32];
    CHECK(v380_crypto_rand_bytes(a, sizeof(a)) == V380_CRYPTO_OK);
    CHECK(v380_crypto_rand_bytes(b, sizeof(b)) == V380_CRYPTO_OK);
    CHECK(memcmp(a, b, sizeof(a)) != 0);
    CHECK(v380_crypto_rand_bytes(a, 0) == V380_CRYPTO_E_PARAM);
    CHECK(v380_crypto_rand_bytes(NULL, 4) == V380_CRYPTO_E_PARAM);
    CHECK(v380_crypto_rand_bytes(a, 4097) == V380_CRYPTO_E_PARAM);
    return 0;
}

static int rand_alnum_charset(void)
{
    /* Every draw must stay inside [A-Za-z0-9]; several draws must differ. */
    char a[17];
    char b[17];
    for (int round = 0; round < 16; round++) {
        CHECK(v380_crypto_rand_alnum(a, 16) == V380_CRYPTO_OK);
        for (size_t i = 0; i < 16; i++) {
            bool alnum = ((a[i] >= '0') && (a[i] <= '9')) ||
                         ((a[i] >= 'A') && (a[i] <= 'Z')) ||
                         ((a[i] >= 'a') && (a[i] <= 'z'));
            CHECK(alnum);
        }
        if (round == 0) {
            CHECK(v380_crypto_rand_alnum(b, 16) == V380_CRYPTO_OK);
            CHECK(memcmp(a, b, 16) != 0);
        }
    }
    /* Every alphabet character is reachable within a bounded number of
     * 16-byte draws (62 chars; coupon collector bound well under 512). */
    bool seen[62];
    (void)memset(seen, 0, sizeof(seen));
    for (int round = 0; round < 512; round++) {
        char buf[17];
        CHECK(v380_crypto_rand_alnum(buf, 16) == V380_CRYPTO_OK);
        for (size_t i = 0; i < 16; i++) {
            int idx = (buf[i] >= 'a') ? (26 + (buf[i] - 'a'))
                                      : ((buf[i] >= 'A') ? (buf[i] - 'A')
                                                         : 52 + (buf[i] - '0'));
            CHECK((idx >= 0) && (idx < 62));
            seen[idx] = true;
        }
    }
    for (size_t i = 0; i < 62; i++) {
        CHECK(seen[i]);
    }
    CHECK(v380_crypto_rand_alnum(NULL, 16) == V380_CRYPTO_E_PARAM);
    CHECK(v380_crypto_rand_alnum(a, 0) == V380_CRYPTO_E_PARAM);
    CHECK(v380_crypto_rand_alnum(a, 65) == V380_CRYPTO_E_PARAM);
    return 0;
}

static int rand_below_bounds(void)
{
    uint32_t v = 999u;
    for (int i = 0; i < 256; i++) {
        CHECK(v380_crypto_rand_below(7u, &v) == V380_CRYPTO_OK);
        CHECK(v < 7u);
    }
    /* Every residue of a small bound appears within a bounded number of
     * draws. */
    bool seen[7];
    (void)memset(seen, 0, sizeof(seen));
    for (int i = 0; i < 512; i++) {
        CHECK(v380_crypto_rand_below(7u, &v) == V380_CRYPTO_OK);
        seen[v] = true;
    }
    for (size_t i = 0; i < 7; i++) {
        CHECK(seen[i]);
    }
    CHECK(v380_crypto_rand_below(1u, &v) == V380_CRYPTO_E_PARAM);
    CHECK(v380_crypto_rand_below(257u, &v) == V380_CRYPTO_E_PARAM);
    CHECK(v380_crypto_rand_below(7u, NULL) == V380_CRYPTO_E_PARAM);
    return 0;
}

/* Bounds that divide 256 used to map limit to 0 and fail every draw; the
 * documented range includes all of them, up to and including 256. */
static int rand_below_divisors(void)
{
    static const uint32_t bounds[] = { 2u,  4u,  8u,  16u, 32u,
                                       64u, 128u, 256u };
    for (size_t i = 0; i < (sizeof(bounds) / sizeof(bounds[0])); i++) {
        for (int draw = 0; draw < 32; draw++) {
            uint32_t v = 999u;
            CHECK(v380_crypto_rand_below(bounds[i], &v) == V380_CRYPTO_OK);
            CHECK(v < bounds[i]);
        }
    }
    /* Bound 2 must reach both residues. */
    bool seen[2] = { false, false };
    for (int draw = 0; draw < 64; draw++) {
        uint32_t v = 0;
        CHECK(v380_crypto_rand_below(2u, &v) == V380_CRYPTO_OK);
        CHECK(v < 2u);
        seen[v] = true;
    }
    CHECK(seen[0] && seen[1]);
    /* Bound 255 is not a divisor but shares the upper boundary path. */
    for (int draw = 0; draw < 16; draw++) {
        uint32_t v = 999u;
        CHECK(v380_crypto_rand_below(255u, &v) == V380_CRYPTO_OK);
        CHECK(v < 255u);
    }
    return 0;
}

static int zero_wipes(void)
{
    uint8_t buf[32];
    (void)memset(buf, 0xa5, sizeof(buf));
    v380_crypto_zero(buf, sizeof(buf));
    for (size_t i = 0; i < sizeof(buf); i++) {
        CHECK(buf[i] == 0);
    }
    v380_crypto_zero(NULL, 4); /* tolerated no-op via assertion guard */
    v380_crypto_zero(buf, 0);  /* tolerated no-op via assertion guard */
    return 0;
}

/* Media key derivation (docs/PROTOCOL.md section 7): LE32 ticket followed by
 * the two fixed constants. */
static int media_key_layout(void)
{
    static const uint8_t expected[16] = {
        0x44, 0x33, 0x22, 0x11, 0x5c, 0x79, 0x14, 0x2c,
        0x46, 0x23, 0x81, 0x61, 0xf0, 0x0d, 0x80, 0x82,
    };
    uint8_t key[16];
    CHECK(v380_crypto_media_key(UINT32_C(0x11223344), key) ==
          V380_CRYPTO_OK);
    CHECK(memcmp(key, expected, sizeof(expected)) == 0);
    CHECK(v380_crypto_media_key(0u, NULL) == V380_CRYPTO_E_PARAM);
    return 0;
}

/* The reused media context decrypts 64 of every 80 bytes in place, leaves
 * the 16 plaintext bytes and a trailing partial group untouched, and can be
 * re-keyed without reallocation. */
static int media_decrypt_strided(void)
{
    enum { GROUPS = 3, TAIL = 40, SPAN = (GROUPS * 80) + TAIL };
    uint8_t key[16];
    uint8_t key2[16];
    uint8_t buf[SPAN];
    uint8_t plain[SPAN];
    uint8_t enc[64];
    CHECK(v380_crypto_media_key(0x01020304u, key) == V380_CRYPTO_OK);
    CHECK(v380_crypto_media_key(0x55667788u, key2) == V380_CRYPTO_OK);
    for (size_t g = 0; g < (size_t)GROUPS; g++) {
        for (size_t i = 0; i < 64u; i++) {
            buf[(g * 80u) + i] = (uint8_t)((g * 64u) + i + 1u);
        }
        (void)memset(buf + (g * 80u) + 64u, 0xee, 16u);
    }
    for (size_t i = 0; i < (size_t)TAIL; i++) {
        buf[((size_t)GROUPS * 80u) + i] = (uint8_t)(0x40u + i);
    }
    (void)memcpy(plain, buf, sizeof(plain));
    for (size_t g = 0; g < (size_t)GROUPS; g++) {
        CHECK(v380_crypto_aes128_ecb_encrypt(key, plain + (g * 80u), 64u,
                                             enc) == V380_CRYPTO_OK);
        (void)memcpy(buf + (g * 80u), enc, sizeof(enc));
    }

    v380_crypto_ecb *ecb = v380_crypto_ecb_new();
    CHECK(ecb != NULL);
    CHECK(v380_crypto_ecb_decrypt_strided(ecb, buf, sizeof(buf)) ==
          V380_CRYPTO_E_STATE);
    CHECK(v380_crypto_ecb_set_key(ecb, key) == V380_CRYPTO_OK);
    CHECK(v380_crypto_ecb_decrypt_strided(ecb, buf, sizeof(buf)) ==
          V380_CRYPTO_OK);
    CHECK(memcmp(buf, plain, sizeof(plain)) == 0);

    /* Re-key with a second ticket's key; the context is reused. */
    for (size_t g = 0; g < (size_t)GROUPS; g++) {
        CHECK(v380_crypto_aes128_ecb_encrypt(key2, plain + (g * 80u), 64u,
                                             enc) == V380_CRYPTO_OK);
        (void)memcpy(buf + (g * 80u), enc, sizeof(enc));
    }
    CHECK(v380_crypto_ecb_set_key(ecb, key2) == V380_CRYPTO_OK);
    CHECK(v380_crypto_ecb_decrypt_strided(ecb, buf, sizeof(buf)) ==
          V380_CRYPTO_OK);
    CHECK(memcmp(buf, plain, sizeof(plain)) == 0);

    /* Trailing partial group of 64..79 bytes has its first 64 bytes encrypted
     * and the remaining 0..15 bytes in the clear. */
    uint8_t tail_plain[80 + 70];
    uint8_t tail_buf[sizeof(tail_plain)];
    for (size_t i = 0; i < sizeof(tail_plain); i++) {
        tail_plain[i] = (uint8_t)(i * 3u + 1u);
    }
    (void)memcpy(tail_buf, tail_plain, sizeof(tail_plain));
    CHECK(v380_crypto_aes128_ecb_encrypt(key2, tail_plain, 64u, enc) ==
          V380_CRYPTO_OK);
    (void)memcpy(tail_buf, enc, sizeof(enc));
    CHECK(v380_crypto_aes128_ecb_encrypt(key2, tail_plain + 80u, 64u, enc) ==
          V380_CRYPTO_OK);
    (void)memcpy(tail_buf + 80u, enc, sizeof(enc));
    CHECK(v380_crypto_ecb_decrypt_strided(ecb, tail_buf, sizeof(tail_buf)) ==
          V380_CRYPTO_OK);
    CHECK(memcmp(tail_buf, tail_plain, sizeof(tail_plain)) == 0);

    CHECK(v380_crypto_ecb_decrypt_strided(ecb, buf, 0u) == V380_CRYPTO_OK);
    CHECK(v380_crypto_ecb_decrypt_strided(NULL, buf, 80u) ==
          V380_CRYPTO_E_PARAM);
    CHECK(v380_crypto_ecb_decrypt_strided(ecb, NULL, 80u) ==
          V380_CRYPTO_E_PARAM);
    CHECK(v380_crypto_ecb_decrypt_strided(
              ecb, buf, ((size_t)8u * 1024u * 1024u) + 1u) ==
          V380_CRYPTO_E_PARAM);
    CHECK(v380_crypto_ecb_set_key(NULL, key) == V380_CRYPTO_E_PARAM);
    CHECK(v380_crypto_ecb_set_key(ecb, NULL) == V380_CRYPTO_E_PARAM);
    v380_crypto_ecb_free(ecb);
    v380_crypto_ecb_free(NULL); /* tolerated */
    return 0;
}

/* M5: contiguous in-place AES-128-ECB decryption for audio frames. */
static int media_decrypt_contiguous(void)
{
    uint8_t key[16];
    uint8_t plain[480];
    uint8_t buf[480];
    CHECK(v380_crypto_media_key(0x2468ace0u, key) == V380_CRYPTO_OK);
    for (size_t i = 0; i < sizeof(plain); i++) {
        plain[i] = (uint8_t)(i * 5u + 3u);
    }
    CHECK(v380_crypto_aes128_ecb_encrypt(key, plain, sizeof(plain), buf) ==
          V380_CRYPTO_OK);

    v380_crypto_ecb *ecb = v380_crypto_ecb_new();
    CHECK(ecb != NULL);
    CHECK(v380_crypto_ecb_decrypt(ecb, buf, sizeof(buf)) ==
          V380_CRYPTO_E_STATE);
    CHECK(v380_crypto_ecb_set_key(ecb, key) == V380_CRYPTO_OK);
    CHECK(v380_crypto_ecb_decrypt(ecb, buf, sizeof(buf)) == V380_CRYPTO_OK);
    CHECK(memcmp(buf, plain, sizeof(plain)) == 0);
    /* Zero-length, non-multiple of 16, NULL, and oversize checks. */
    CHECK(v380_crypto_ecb_decrypt(ecb, buf, 0u) == V380_CRYPTO_E_PARAM);
    CHECK(v380_crypto_ecb_decrypt(ecb, buf, 15u) == V380_CRYPTO_E_PARAM);
    CHECK(v380_crypto_ecb_decrypt(NULL, buf, 16u) == V380_CRYPTO_E_PARAM);
    CHECK(v380_crypto_ecb_decrypt(ecb, NULL, 16u) == V380_CRYPTO_E_PARAM);
    CHECK(v380_crypto_ecb_decrypt(ecb, buf, 4096u + 16u) ==
          V380_CRYPTO_E_PARAM);
    v380_crypto_ecb_free(ecb);
    return 0;
}

int main(void)
{
    RUN(aes_kat);
    RUN(aes_params);
    RUN(rand_bytes_differs);
    RUN(rand_alnum_charset);
    RUN(rand_below_bounds);
    RUN(rand_below_divisors);
    RUN(zero_wipes);
    RUN(media_key_layout);
    RUN(media_decrypt_strided);
    RUN(media_decrypt_contiguous);
    return test_report();
}
