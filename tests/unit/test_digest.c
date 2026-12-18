/* SPDX-License-Identifier: GPL-2.0-only */

/* Unit tests for the optional Digest authentication helper (RFC 2617 MD5):
 * challenge format, qop and legacy response verification, malformed headers,
 * and credential wiping. */

#include "test_util.h"
#include "v380/digest.h"

#include <openssl/evp.h>
#include <stdio.h>
#include <string.h>

static bool md5_hex(const char *data, char out[V380_DIGEST_HEX_LEN + 1u])
{
    static const char digits[] = "0123456789abcdef";
    unsigned char md[EVP_MAX_MD_SIZE];
    unsigned int mdlen = 0u;
    if ((data == NULL) ||
        (EVP_Digest(data, strlen(data), md, &mdlen, EVP_md5(), NULL) != 1) ||
        (mdlen != 16u)) {
        return false;
    }
    for (size_t i = 0u; i < 16u; i++) {
        out[2u * i] = digits[md[i] >> 4u];
        out[(2u * i) + 1u] = digits[md[i] & 0x0fu];
    }
    out[V380_DIGEST_HEX_LEN] = '\0';
    return true;
}

static void build_ha1(const char *user, const char *password, char out[33])
{
    char buf[160];
    (void)snprintf(buf, sizeof(buf), "%s:%s:%s", user, V380_DIGEST_REALM,
                   password);
    CHECKV(md5_hex(buf, out));
}

static void build_response(const char *user, const char *password,
                           const char *method, const char *uri,
                           const char *nonce, const char *nc,
                           const char *cnonce, bool with_qop, char out[33])
{
    char ha1[33];
    char ha2[33];
    char buf[320];
    build_ha1(user, password, ha1);
    (void)snprintf(buf, sizeof(buf), "%s:%s", method, uri);
    CHECKV(md5_hex(buf, ha2));
    if (with_qop) {
        (void)snprintf(buf, sizeof(buf), "%s:%s:%s:%s:auth:%s", ha1, nonce, nc,
                       cnonce, ha2);
    } else {
        (void)snprintf(buf, sizeof(buf), "%s:%s:%s", ha1, nonce, ha2);
    }
    CHECKV(md5_hex(buf, out));
}

static int auth_init_and_challenge(void)
{
    v380_digest_auth auth;
    CHECK(v380_digest_auth_init(&auth, false, NULL, NULL) == V380_DIGEST_OK);
    CHECK(!auth.enabled);
    CHECK(!v380_digest_challenge(&auth, true, NULL, 0u, NULL));
    char small[8];
    size_t len = 0u;
    CHECK(!v380_digest_challenge(&auth, true, small, sizeof(small), &len));
    CHECK(v380_digest_auth_init(&auth, true, NULL, "pw") ==
          V380_DIGEST_E_PARAM);
    CHECK(v380_digest_auth_init(&auth, true, "user", NULL) ==
          V380_DIGEST_E_PARAM);
    CHECK(v380_digest_auth_init(&auth, true, "", "pw") == V380_DIGEST_E_PARAM);
    CHECK(v380_digest_auth_init(&auth, true, "user", "") ==
          V380_DIGEST_E_PARAM);
    char longpw[64];
    (void)memset(longpw, 'x', sizeof(longpw));
    longpw[sizeof(longpw) - 1u] = '\0';
    CHECK(v380_digest_auth_init(&auth, true, "user", longpw) ==
          V380_DIGEST_E_PARAM);

    CHECK(v380_digest_auth_init(&auth, true, "v380", "secret") ==
          V380_DIGEST_OK);
    CHECK(auth.enabled);
    CHECK(strcmp(auth.user, "v380") == 0);
    CHECK(strlen(auth.nonce) == V380_DIGEST_NONCE_HEX);
    char challenge[V380_DIGEST_HEADER_MAX];
    len = 0u;
    CHECK(
        v380_digest_challenge(&auth, true, challenge, sizeof(challenge), &len));
    CHECK(strncmp(challenge, "Digest realm=\"v380-restreamer\"", 29u) == 0);
    CHECK(strstr(challenge, "qop=\"auth\"") != NULL);
    CHECK(strstr(challenge, "algorithm=MD5") != NULL);
    CHECK(len == strlen(challenge));
    CHECK(v380_digest_challenge(&auth, false, challenge, sizeof(challenge),
                                &len));
    CHECK(strstr(challenge, "qop=") == NULL);
    v380_digest_auth_zero(&auth);
    CHECK(!auth.enabled);
    CHECK(auth.user[0] == '\0');
    CHECK(auth.password[0] == '\0');
    return 0;
}

static int verify_qop_digest(void)
{
    v380_digest_auth auth;
    CHECK(v380_digest_auth_init(&auth, true, "v380", "secret") ==
          V380_DIGEST_OK);
    char resp[33];
    build_response("v380", "secret", "GET", "/metrics", auth.nonce, "00000001",
                   "abc123", true, resp);
    char header[V380_DIGEST_HEADER_MAX];
    (void)snprintf(
        header, sizeof(header),
        "Digest username=\"v380\", realm=\"v380-restreamer\", nonce=\"%s\", "
        "uri=\"/metrics\", qop=auth, nc=00000001, cnonce=\"abc123\", "
        "response=\"%s\", algorithm=MD5",
        auth.nonce, resp);
    CHECK(v380_digest_verify(&auth, header, "GET", "/metrics") ==
          V380_DIGEST_OK);
    /* Upper-case hex response is equivalent. */
    for (size_t i = 0u; resp[i] != '\0'; i++) {
        if ((resp[i] >= 'a') && (resp[i] <= 'f')) {
            resp[i] = (char)(resp[i] - ('a' - 'A'));
        }
    }
    (void)snprintf(
        header, sizeof(header),
        "Digest username=\"v380\", realm=\"v380-restreamer\", nonce=\"%s\", "
        "uri=\"/metrics\", qop=\"auth\", nc=00000001, cnonce=\"abc123\", "
        "response=\"%s\"",
        auth.nonce, resp);
    CHECK(v380_digest_verify(&auth, header, "GET", "/metrics") ==
          V380_DIGEST_OK);
    CHECK(v380_digest_verify(&auth, header, "POST", "/metrics") ==
          V380_DIGEST_E_AUTH);
    CHECK(v380_digest_verify(&auth, header, "GET", "/healthz") ==
          V380_DIGEST_E_AUTH);

    /* Wrong password, bad nonce, bad algorithm, and malformed headers fail. */
    build_response("v380", "wrong", "GET", "/metrics", auth.nonce, "00000001",
                   "abc123", true, resp);
    (void)snprintf(
        header, sizeof(header),
        "Digest username=\"v380\", realm=\"v380-restreamer\", nonce=\"%s\", "
        "uri=\"/metrics\", qop=auth, nc=00000001, cnonce=\"abc123\", "
        "response=\"%s\"",
        auth.nonce, resp);
    CHECK(v380_digest_verify(&auth, header, "GET", "/metrics") ==
          V380_DIGEST_E_AUTH);
    build_response("v380", "secret", "GET", "/metrics", auth.nonce, "00000001",
                   "abc123", true, resp);
    (void)snprintf(
        header, sizeof(header),
        "Digest username=\"v380\", realm=\"v380-restreamer\", nonce=\"wrong\", "
        "uri=\"/metrics\", qop=auth, nc=00000001, cnonce=\"abc123\", "
        "response=\"%s\"",
        resp);
    CHECK(v380_digest_verify(&auth, header, "GET", "/metrics") ==
          V380_DIGEST_E_AUTH);
    (void)snprintf(
        header, sizeof(header),
        "Digest username=\"v380\", realm=\"v380-restreamer\", nonce=\"%s\", "
        "uri=\"/metrics\", qop=auth, nc=00000001, cnonce=\"abc123\", "
        "response=\"%s\", algorithm=SHA-256",
        auth.nonce, resp);
    CHECK(v380_digest_verify(&auth, header, "GET", "/metrics") ==
          V380_DIGEST_E_AUTH);
    static const char *const bad_headers[] = {
        "Basic dXNlcjpwYXNz",
        "Digest",
        "Digest username=\"v380\"",
        "Digest username=\"v380\", realm=\"v380-restreamer\", nonce=\"x\", "
        "uri=\"/metrics\", response=\"x\"",
        "Digest username=\"v380\", username=\"v380\", "
        "realm=\"v380-restreamer\", "
        "nonce=\"x\", uri=\"/metrics\", response=\"x\"",
        "Digest username=\"unterminated, realm=\"v380-restreamer\"",
        "Digest username=\"v380\", realm=\"v380-restreamer\", nonce=\"x\", "
        "uri=\"/metrics\", response=\"x\", junk",
        ""};
    for (size_t i = 0u; i < sizeof(bad_headers) / sizeof(bad_headers[0]); i++) {
        CHECK(v380_digest_verify(&auth, bad_headers[i], "GET", "/metrics") ==
              V380_DIGEST_E_AUTH);
    }
    v380_digest_auth_zero(&auth);
    return 0;
}

static int verify_legacy_rtsp_digest(void)
{
    v380_digest_auth auth;
    CHECK(v380_digest_auth_init(&auth, true, "v380", "secret") ==
          V380_DIGEST_OK);
    char resp[33];
    build_response("v380", "secret", "DESCRIBE",
                   "rtsp://127.0.0.1:8554/cam/front/sd", auth.nonce, "0", "0",
                   false, resp);
    char header[V380_DIGEST_HEADER_MAX];
    (void)snprintf(
        header, sizeof(header),
        "Digest username=\"v380\", realm=\"v380-restreamer\", nonce=\"%s\", "
        "uri=\"rtsp://127.0.0.1:8554/cam/front/sd\", response=\"%s\"",
        auth.nonce, resp);
    CHECK(v380_digest_verify(&auth, header, "DESCRIBE",
                             "rtsp://127.0.0.1:8554/cam/front/sd") ==
          V380_DIGEST_OK);
    /* Legacy Digest rejects stray qop fields. */
    (void)snprintf(header, sizeof(header),
                   "Digest username=\"v380\", realm=\"v380-restreamer\", "
                   "nonce=\"%s\", uri=\"/metrics\", response=\"%s\", "
                   "nc=00000001",
                   auth.nonce, resp);
    CHECK(v380_digest_verify(&auth, header, "DESCRIBE",
                             "rtsp://127.0.0.1:8554/cam/front/sd") ==
          V380_DIGEST_E_AUTH);
    v380_digest_auth_zero(&auth);
    return 0;
}

int main(void)
{
    RUN(auth_init_and_challenge);
    RUN(verify_qop_digest);
    RUN(verify_legacy_rtsp_digest);
    return test_report();
}
