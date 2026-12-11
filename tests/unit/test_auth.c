/* SPDX-License-Identifier: GPL-2.0-only */

/* Auth unit tests (PLAN.md sections 8, 9, 17): request layout, the
 * deterministic password-envelope vector (independently computed with the
 * openssl CLI from the spec in docs/PROTOCOL.md section 3.1), response
 * parsing, capability decode, and result classification. All inputs are
 * synthetic; no real device data. */

#include "test_util.h"
#include "v380/auth.h"
#include "v380/crypto.h"
#include "v380/endian.h"

#include <stdio.h>
#include <string.h>

/* Envelope vector: password "s3cr3t-pass", random key "AbCdEfGhIjKlMnOp".
 * ct = AES128_ECB(rand_key, AES128_ECB("macrovideo+*#!^@", pw48)). */
static const char vec_key[V380_AUTH_KEY_LEN + 1] = "AbCdEfGhIjKlMnOp";
static const uint8_t vec_ct[48] = {
    0x95, 0x31, 0x31, 0xf3, 0x3c, 0xe8, 0x77, 0x8d, 0x51, 0x51, 0x82,
    0x31, 0x1d, 0x8d, 0xa6, 0x8c, 0x66, 0xf1, 0x55, 0x04, 0x54, 0xa9,
    0x17, 0x0b, 0xaa, 0xba, 0x5f, 0xdf, 0x63, 0x48, 0x4e, 0xc9, 0x66,
    0xf1, 0x55, 0x04, 0x54, 0xa9, 0x17, 0x0b, 0xaa, 0xba, 0x5f, 0xdf,
    0x63, 0x48, 0x4e, 0xc9,
};

static int envelope_vector(void)
{
    uint8_t env[V380_AUTH_ENVELOPE_LEN];
    CHECK(v380_auth_build_envelope("s3cr3t-pass", 11, (const uint8_t *)vec_key, env) ==
          V380_AUTH_E_OK);
    CHECK(memcmp(env, vec_key, V380_AUTH_KEY_LEN) == 0);
    CHECK(memcmp(env + V380_AUTH_KEY_LEN, vec_ct, V380_AUTH_CT_LEN) == 0);

    /* Parameter validation. */
    CHECK(v380_auth_build_envelope(NULL, 4, (const uint8_t *)vec_key, env) ==
          V380_AUTH_E_PARAM);
    CHECK(v380_auth_build_envelope("pw", 0, (const uint8_t *)vec_key, env) ==
          V380_AUTH_E_PARAM);
    CHECK(v380_auth_build_envelope("pw", 2, NULL, env) == V380_AUTH_E_PARAM);
    CHECK(v380_auth_build_envelope("pw", 2, (const uint8_t *)vec_key, NULL) ==
          V380_AUTH_E_PARAM);
    /* 49 bytes exceed the envelope block and must be rejected, not
     * truncated (PLAN.md section 13.1). */
    char big[V380_AUTH_CT_LEN + 1];
    (void)memset(big, 'x', sizeof(big));
    CHECK(v380_auth_build_envelope(big, sizeof(big), (const uint8_t *)vec_key, env) ==
          V380_AUTH_E_PARAM);
    /* Exactly 48 bytes are accepted. */
    CHECK(v380_auth_build_envelope(big, V380_AUTH_CT_LEN,
                                   (const uint8_t *)vec_key, env) ==
          V380_AUTH_E_OK);
    return 0;
}

static int envelope_roundtrip(void)
{
    /* Decrypting the envelope with the random key must yield the
     * fixed-key ciphertext; decrypting again with the fixed key must
     * recover the zero-padded password (docs/PROTOCOL.md section 3.1). */
    static const char fixed[V380_AUTH_KEY_LEN + 1] = "macrovideo+*#!^@";
    const char *pw = "another-passphrase";
    uint8_t env[V380_AUTH_ENVELOPE_LEN];
    uint8_t fixed_ct[V380_AUTH_CT_LEN];
    uint8_t block[V380_AUTH_CT_LEN];
    CHECK(v380_auth_build_envelope(pw, strlen(pw), (const uint8_t *)vec_key, env) ==
          V380_AUTH_E_OK);
    CHECK(v380_crypto_aes128_ecb_decrypt((const uint8_t *)vec_key,
                                         env + V380_AUTH_KEY_LEN,
                                         V380_AUTH_CT_LEN, fixed_ct) ==
          V380_CRYPTO_OK);
    CHECK(v380_crypto_aes128_ecb_decrypt((const uint8_t *)fixed, fixed_ct,
                                         V380_AUTH_CT_LEN, block) ==
          V380_CRYPTO_OK);
    size_t pwlen = strlen(pw);
    CHECK(memcmp(block, pw, pwlen) == 0);
    for (size_t i = pwlen; i < V380_AUTH_CT_LEN; i++) {
        CHECK(block[i] == 0);
    }
    v380_crypto_zero(fixed_ct, sizeof(fixed_ct));
    v380_crypto_zero(block, sizeof(block));
    return 0;
}

static int request_layout(void)
{
    uint8_t env[V380_AUTH_ENVELOPE_LEN];
    uint8_t req[V380_AUTH_REQ_SIZE];
    for (size_t i = 0; i < sizeof(env); i++) {
        env[i] = (uint8_t)(0x10 + i);
    }
    CHECK(v380_auth_build_request(12345u, "12345", env, req) ==
          V380_AUTH_E_OK);
    CHECK(v380_rd_le32(req + 0) == 1167u);
    CHECK(v380_rd_le32(req + 4) == 120u);
    CHECK(req[8] == 0x1f);
    CHECK(v380_rd_le32(req + 9) == 1u);
    CHECK(v380_rd_le32(req + 13) == 12345u);
    /* Timestamp field stays zero. */
    for (size_t i = 17; i < 49; i++) {
        CHECK(req[i] == 0);
    }
    /* Username zero-padded at offset 49. */
    CHECK(memcmp(req + 49, "12345", 5) == 0);
    for (size_t i = 54; i < 81; i++) {
        CHECK(req[i] == 0);
    }
    /* Envelope at offset 81. */
    CHECK(memcmp(req + 81, env, sizeof(env)) == 0);
    /* Padding to the end. */
    for (size_t i = 145; i < V380_AUTH_REQ_SIZE; i++) {
        CHECK(req[i] == 0);
    }

    /* Parameter validation. */
    CHECK(v380_auth_build_request(1u, NULL, env, req) == V380_AUTH_E_PARAM);
    CHECK(v380_auth_build_request(1u, "", env, req) == V380_AUTH_E_PARAM);
    char longname[V380_AUTH_USERNAME_LEN + 2];
    (void)memset(longname, 'a', sizeof(longname));
    longname[sizeof(longname) - 1] = '\0';
    CHECK(v380_auth_build_request(1u, longname, env, req) ==
          V380_AUTH_E_PARAM);
    CHECK(v380_auth_build_request(1u, "user", NULL, req) ==
          V380_AUTH_E_PARAM);
    CHECK(v380_auth_build_request(1u, "user", env, NULL) ==
          V380_AUTH_E_PARAM);
    /* A 32-byte username exactly fills its field. */
    char name32[V380_AUTH_USERNAME_LEN + 1];
    (void)memset(name32, 'u', V380_AUTH_USERNAME_LEN);
    name32[V380_AUTH_USERNAME_LEN] = '\0';
    CHECK(v380_auth_build_request(2u, name32, env, req) == V380_AUTH_E_OK);
    CHECK(memcmp(req + 49, name32, V380_AUTH_USERNAME_LEN) == 0);
    return 0;
}

/* Builds a synthetic 256-byte cmd 1168 response with distinctive fields. */
static void build_response(uint8_t *r, uint32_t result)
{
    (void)memset(r, 0, V380_AUTH_RESP_SIZE);
    v380_wr_le32(r + 0, 1168u);
    v380_wr_le32(r + 4, result);
    v380_wr_le32(r + 8, 77u);
    r[12] = 31u;
    v380_wr_le32(r + 13, 0xaabbccddu);
    v380_wr_le32(r + 17, 0x11223344u);
    r[21] = 9u;
    r[22] = 8u;
    v380_wr_le16(r + 23, 0x1234u);
    r[25] = 1u;
    r[26] = 0x55u; /* reserved byte: must not shift or pollute domain */
    (void)memcpy(r + 27, "domain.example", 14);
    v380_wr_le32(r + 59, 12345u);
    r[63] = 2u; /* channels */
    r[64] = 1u; /* audio */
    r[65] = 1u; /* video */
    r[66] = 1u; /* speak */
    r[67] = 1u; /* ptz */
    r[68] = 1u; /* reverse */
    r[69] = 1u; /* ptz-x */
    r[70] = 3u; /* ptz-x count */
    r[71 + 7] = 3u;  /* light bits */
    r[71 + 8] = 7u;  /* voice */
    r[71 + 9] = 1u;  /* starlight */
    r[71 + 10] = 2u; /* motion tracking */
    r[71 + 11] = 4u; /* sensitivity */
    r[71 + 12] = 10u; /* zoom */
    r[71 + 13] = 1u; /* topology */
    r[71 + 14] = 2u; /* ptz type */
    r[71 + 15] = 5u; /* battery */
    r[71 + 16] = 6u; /* frequency */
    r[71 + 17] = 8u; /* thermal */
    r[71 + 18] = 9u; /* ptz type 2 */
}

static int response_parse(void)
{
    uint8_t r[V380_AUTH_RESP_SIZE];
    build_response(r, V380_AUTH_RESULT_OK);
    v380_auth_response resp;
    (void)memset(&resp, 0, sizeof(resp));
    CHECK(v380_auth_parse_response(r, &resp) == V380_AUTH_E_OK);
    CHECK(resp.result == V380_AUTH_RESULT_OK);
    CHECK(resp.value == 77u);
    CHECK(resp.device_version == 31u);
    CHECK(resp.ticket == 0xaabbccddu);
    CHECK(resp.session == 0x11223344u);
    CHECK(resp.device_type == 9u);
    CHECK(resp.camera_type == 8u);
    CHECK(resp.vendor == 0x1234u);
    CHECK(resp.domain_exists);
    CHECK(strcmp(resp.domain, "domain.example") == 0);
    CHECK(resp.device_id == 12345u);
    CHECK(resp.caps.channels == 2u);
    CHECK(resp.caps.audio);
    CHECK(resp.caps.video);
    CHECK(resp.caps.speak);
    CHECK(resp.caps.ptz);
    CHECK(resp.caps.reverse);
    CHECK(resp.caps.ptz_x);
    CHECK(resp.caps.ptz_x_count == 3u);
    CHECK(resp.caps.light_bits == 3u);
    CHECK(resp.caps.voice == 7u);
    CHECK(resp.caps.starlight == 1u);
    CHECK(resp.caps.motion_tracking == 2u);
    CHECK(resp.caps.sensitivity == 4u);
    CHECK(resp.caps.zoom == 10u);
    CHECK(resp.caps.topology == 1u);
    CHECK(resp.caps.ptz_type == 2u);
    CHECK(resp.caps.battery == 5u);
    CHECK(resp.caps.frequency == 6u);
    CHECK(resp.caps.thermal == 8u);
    CHECK(resp.caps.ptz_type2 == 9u);

    /* Wrong command is a parse error, not a garbage response. */
    v380_wr_le32(r + 0, 1169u);
    CHECK(v380_auth_parse_response(r, &resp) == V380_AUTH_E_PARSE);
    v380_wr_le32(r + 0, 1168u);
    CHECK(v380_auth_parse_response(NULL, &resp) == V380_AUTH_E_PARAM);
    CHECK(v380_auth_parse_response(r, NULL) == V380_AUTH_E_PARAM);

    /* A domain of exactly 32 bytes spans offsets 27..58 (adjacent to
     * device_id at 59) and is NUL-terminated. */
    build_response(r, V380_AUTH_RESULT_OK);
    r[26] = 0u;
    for (size_t i = 0; i < V380_AUTH_DOMAIN_LEN; i++) {
        r[27 + i] = 'd';
    }
    r[58] = 'z';
    CHECK(v380_auth_parse_response(r, &resp) == V380_AUTH_E_OK);
    CHECK(strlen(resp.domain) == V380_AUTH_DOMAIN_LEN);
    CHECK(resp.domain[31] == 'z');
    CHECK(resp.device_id == 12345u);
    return 0;
}

static int classify_results(void)
{
    CHECK(v380_auth_classify(1001u) == V380_AUTH_CLASS_OK);
    CHECK(v380_auth_classify(1011u) == V380_AUTH_CLASS_REJECT_USER);
    CHECK(v380_auth_classify(1012u) == V380_AUTH_CLASS_REJECT_PASSWORD);
    CHECK(v380_auth_classify(1018u) == V380_AUTH_CLASS_REJECT_DEVICE);
    CHECK(v380_auth_classify(0u) == V380_AUTH_CLASS_OTHER);
    CHECK(v380_auth_classify(20017u) == V380_AUTH_CLASS_OTHER);
    CHECK(strcmp(v380_auth_class_name(V380_AUTH_CLASS_OK), "ok") == 0);
    CHECK(strcmp(v380_auth_class_name(V380_AUTH_CLASS_REJECT_USER),
                 "invalid_username") == 0);
    CHECK(strcmp(v380_auth_class_name(V380_AUTH_CLASS_REJECT_PASSWORD),
                 "invalid_password") == 0);
    CHECK(strcmp(v380_auth_class_name(V380_AUTH_CLASS_REJECT_DEVICE),
                 "invalid_device") == 0);
    CHECK(strcmp(v380_auth_class_name(V380_AUTH_CLASS_OTHER),
                 "camera_specific") == 0);
    return 0;
}

int main(void)
{
    RUN(envelope_vector);
    RUN(envelope_roundtrip);
    RUN(request_layout);
    RUN(response_parse);
    RUN(classify_results);
    return test_report();
}
