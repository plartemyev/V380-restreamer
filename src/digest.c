/* SPDX-License-Identifier: GPL-2.0-only */

/* Optional Digest authentication (RFC 2617) shared by HTTP/ONVIF and RTSP.
 * MD5 comes from OpenSSL EVP; credentials and temporary password hashes are
 * wiped before returning. All parsing is bounded by fixed buffers. */

#include "v380/digest.h"

#include "v380/assert.h"
#include "v380/crypto.h"

#include <openssl/crypto.h>
#include <openssl/evp.h>
#include <stdio.h>
#include <string.h>

#define V380_DIGEST_FIELD_MAX 64u
#define V380_DIGEST_REALM_MAX 64u
#define V380_DIGEST_HA1_IN_MAX 160u
#define V380_DIGEST_HA2_IN_MAX 320u
#define V380_DIGEST_FINAL_IN_MAX 320u

typedef struct {
    char username[V380_CONFIG_USERNAME_MAX + 1];
    char realm[V380_DIGEST_REALM_MAX + 1];
    char nonce[V380_DIGEST_NONCE_HEX + 1];
    char uri[V380_DIGEST_URI_MAX + 1];
    char response[V380_DIGEST_HEX_LEN + 1];
    char qop[V380_DIGEST_FIELD_MAX + 1];
    char nc[V380_DIGEST_FIELD_MAX + 1];
    char cnonce[V380_DIGEST_FIELD_MAX + 1];
    char algorithm[V380_DIGEST_FIELD_MAX + 1];
    bool has_username;
    bool has_realm;
    bool has_nonce;
    bool has_uri;
    bool has_response;
    bool has_qop;
    bool has_nc;
    bool has_cnonce;
    bool has_algorithm;
} digest_fields;

typedef struct {
    char ha1_in[V380_DIGEST_HA1_IN_MAX];
    char ha1[V380_DIGEST_HEX_LEN + 1u];
    char ha2_in[V380_DIGEST_HA2_IN_MAX];
    char ha2[V380_DIGEST_HEX_LEN + 1u];
    char final_in[V380_DIGEST_FINAL_IN_MAX];
    char expected[V380_DIGEST_HEX_LEN + 1u];
    char response[V380_DIGEST_HEX_LEN + 1u];
} digest_scratch;

static char digest_lower(char c)
{
    return ((c >= 'A') && (c <= 'Z')) ? (char)(c + ('a' - 'A')) : c;
}

static bool digest_ci_eq(const char *s, size_t n, const char *lit)
{
    if (!V380_ASSERT(s != NULL) || !V380_ASSERT(lit != NULL)) {
        return false;
    }
    size_t ln = strlen(lit);
    if (n != ln) {
        return false;
    }
    for (size_t i = 0u; i < n; i++) {
        if (digest_lower(s[i]) != digest_lower(lit[i])) {
            return false;
        }
    }
    return true;
}

static bool hex_digit(char c, uint32_t *out)
{
    if (!V380_ASSERT(out != NULL)) {
        return false;
    }
    if ((c >= '0') && (c <= '9')) {
        *out = (uint32_t)(c - '0');
        return true;
    }
    if ((c >= 'a') && (c <= 'f')) {
        *out = 10u + (uint32_t)(c - 'a');
        return true;
    }
    if ((c >= 'A') && (c <= 'F')) {
        *out = 10u + (uint32_t)(c - 'A');
        return true;
    }
    return false;
}

static bool md5_hex(const char *data, size_t len,
                    char out[V380_DIGEST_HEX_LEN + 1u])
{
    if (!V380_ASSERT(data != NULL) || !V380_ASSERT(out != NULL)) {
        return false;
    }
    static const char digits[] = "0123456789abcdef";
    unsigned char md[EVP_MAX_MD_SIZE];
    unsigned int mdlen = 0u;
    int rc = EVP_Digest(data, len, md, &mdlen, EVP_md5(), NULL);
    if ((rc != 1) || (mdlen != 16u)) {
        v380_crypto_zero(md, sizeof(md));
        return false;
    }
    for (size_t i = 0u; i < 16u; i++) {
        out[2u * i] = digits[md[i] >> 4u];
        out[(2u * i) + 1u] = digits[md[i] & 0x0fu];
    }
    out[V380_DIGEST_HEX_LEN] = '\0';
    v380_crypto_zero(md, sizeof(md));
    return true;
}

static void encode_nonce(const uint8_t raw[16],
                         char out[V380_DIGEST_NONCE_HEX + 1u])
{
    if (!V380_ASSERT(raw != NULL) || !V380_ASSERT(out != NULL)) {
        return;
    }
    static const char digits[] = "0123456789abcdef";
    for (size_t i = 0u; i < 16u; i++) {
        out[2u * i] = digits[raw[i] >> 4u];
        out[(2u * i) + 1u] = digits[raw[i] & 0x0fu];
    }
    out[V380_DIGEST_NONCE_HEX] = '\0';
}

v380_digest_err v380_digest_auth_init(v380_digest_auth *auth, bool enabled,
                                      const char *user, const char *password)
{
    if (!V380_ASSERT(auth != NULL)) {
        return V380_DIGEST_E_PARAM;
    }
    (void)memset(auth, 0, sizeof(*auth));
    if (!enabled) {
        return V380_DIGEST_OK;
    }
    if (!V380_ASSERT(user != NULL) || !V380_ASSERT(password != NULL)) {
        return V380_DIGEST_E_PARAM;
    }
    size_t ulen = strlen(user);
    size_t plen = strlen(password);
    if ((ulen == 0u) || (ulen > V380_CONFIG_USERNAME_MAX) || (plen == 0u) ||
        (plen > V380_CONFIG_PASSWORD_MAX)) {
        return V380_DIGEST_E_PARAM;
    }
    (void)memcpy(auth->user, user, ulen + 1u);
    (void)memcpy(auth->password, password, plen + 1u);
    uint8_t raw[16];
    v380_crypto_err crc = v380_crypto_rand_bytes(raw, sizeof(raw));
    if (crc != V380_CRYPTO_OK) {
        v380_crypto_zero(raw, sizeof(raw));
        v380_digest_auth_zero(auth);
        return V380_DIGEST_E_CRYPTO;
    }
    encode_nonce(raw, auth->nonce);
    v380_crypto_zero(raw, sizeof(raw));
    auth->enabled = true;
    return V380_DIGEST_OK;
}

void v380_digest_auth_zero(v380_digest_auth *auth)
{
    if (!V380_ASSERT(auth != NULL)) {
        return;
    }
    v380_crypto_zero(auth, sizeof(*auth));
}

bool v380_digest_challenge(const v380_digest_auth *auth, bool with_qop,
                           char *out, size_t out_cap, size_t *out_len)
{
    if (!V380_ASSERT(auth != NULL) || !V380_ASSERT(out != NULL) ||
        !V380_ASSERT(out_len != NULL) || !V380_ASSERT(out_cap > 0u)) {
        return false;
    }
    if (!auth->enabled) {
        return false;
    }
    int n = snprintf(
        out, out_cap, "Digest realm=\"%s\", nonce=\"%s\", algorithm=MD5%s",
        V380_DIGEST_REALM, auth->nonce, with_qop ? ", qop=\"auth\"" : "");
    if ((n < 0) || ((size_t)n >= out_cap)) {
        return false;
    }
    *out_len = (size_t)n;
    return true;
}

/* Parses one comma-separated value (quoted with backslash escapes or bare
 * token) and advances *pos to the following separator. */
static bool parse_value(const char *s, size_t n, size_t *pos, char *out,
                        size_t cap)
{
    if (!V380_ASSERT(s != NULL) || !V380_ASSERT(pos != NULL) ||
        !V380_ASSERT(out != NULL) || !V380_ASSERT(cap > 0u)) {
        return false;
    }
    size_t p = *pos;
    size_t vlen = 0u;
    if ((p < n) && (s[p] == '"')) {
        p++;
        while ((p < n) && (s[p] != '"')) {
            char c = s[p++];
            if ((c == '\\') && (p < n)) {
                c = s[p++];
            }
            if ((vlen + 1u) >= cap) {
                return false;
            }
            out[vlen++] = c;
        }
        if (p >= n) {
            return false;
        }
        p++;
    } else {
        while ((p < n) && (s[p] != ',') && (s[p] != ' ') && (s[p] != '\t')) {
            if ((vlen + 1u) >= cap) {
                return false;
            }
            out[vlen++] = s[p++];
        }
    }
    while ((p < n) && ((s[p] == ' ') || (s[p] == '\t'))) {
        p++;
    }
    if ((p < n) && (s[p] != ',')) {
        return false;
    }
    out[vlen] = '\0';
    *pos = p;
    return true;
}

static bool copy_field_once(const char *val, char *dst, size_t cap, bool *seen)
{
    if (!V380_ASSERT(val != NULL) || !V380_ASSERT(dst != NULL) ||
        !V380_ASSERT(seen != NULL) || !V380_ASSERT(cap > 0u)) {
        return false;
    }
    if (*seen) {
        return false;
    }
    size_t n = strlen(val);
    if (n >= cap) {
        return false;
    }
    (void)memcpy(dst, val, n + 1u);
    *seen = true;
    return true;
}

static bool store_field(digest_fields *f, const char *key, size_t klen,
                        const char *val)
{
    if (!V380_ASSERT(f != NULL) || !V380_ASSERT(key != NULL) ||
        !V380_ASSERT(val != NULL)) {
        return false;
    }
    if (digest_ci_eq(key, klen, "username")) {
        return copy_field_once(val, f->username, sizeof(f->username),
                               &f->has_username);
    }
    if (digest_ci_eq(key, klen, "realm")) {
        return copy_field_once(val, f->realm, sizeof(f->realm), &f->has_realm);
    }
    if (digest_ci_eq(key, klen, "nonce")) {
        return copy_field_once(val, f->nonce, sizeof(f->nonce), &f->has_nonce);
    }
    if (digest_ci_eq(key, klen, "uri")) {
        return copy_field_once(val, f->uri, sizeof(f->uri), &f->has_uri);
    }
    if (digest_ci_eq(key, klen, "response")) {
        return copy_field_once(val, f->response, sizeof(f->response),
                               &f->has_response);
    }
    if (digest_ci_eq(key, klen, "qop")) {
        return copy_field_once(val, f->qop, sizeof(f->qop), &f->has_qop);
    }
    if (digest_ci_eq(key, klen, "nc")) {
        return copy_field_once(val, f->nc, sizeof(f->nc), &f->has_nc);
    }
    if (digest_ci_eq(key, klen, "cnonce")) {
        return copy_field_once(val, f->cnonce, sizeof(f->cnonce),
                               &f->has_cnonce);
    }
    if (digest_ci_eq(key, klen, "algorithm")) {
        return copy_field_once(val, f->algorithm, sizeof(f->algorithm),
                               &f->has_algorithm);
    }
    return true; /* opaque and other extensions are ignored */
}

static bool parse_digest_fields(const char *s, digest_fields *f)
{
    if (!V380_ASSERT(s != NULL) || !V380_ASSERT(f != NULL)) {
        return false;
    }
    (void)memset(f, 0, sizeof(*f));
    size_t n = strlen(s);
    size_t pos = 0u;
    while ((pos < n) && ((s[pos] == ' ') || (s[pos] == '\t'))) {
        pos++;
    }
    if (((n - pos) < 7u) || !digest_ci_eq(s + pos, 6u, "Digest") ||
        ((s[pos + 6u] != ' ') && (s[pos + 6u] != '\t'))) {
        return false;
    }
    pos += 6u;
    while (pos < n) {
        while ((pos < n) &&
               ((s[pos] == ' ') || (s[pos] == '\t') || (s[pos] == ','))) {
            pos++;
        }
        if (pos >= n) {
            break;
        }
        size_t key_start = pos;
        while ((pos < n) && (s[pos] != '=') && (s[pos] != ',') &&
               (s[pos] != ' ') && (s[pos] != '\t')) {
            pos++;
        }
        size_t klen = pos - key_start;
        while ((pos < n) && ((s[pos] == ' ') || (s[pos] == '\t'))) {
            pos++;
        }
        if ((klen == 0u) || (pos >= n) || (s[pos] != '=')) {
            return false;
        }
        pos++;
        while ((pos < n) && ((s[pos] == ' ') || (s[pos] == '\t'))) {
            pos++;
        }
        char value[V380_DIGEST_URI_MAX + 1u];
        if (!parse_value(s, n, &pos, value, sizeof(value)) ||
            !store_field(f, s + key_start, klen, value)) {
            return false;
        }
    }
    return f->has_username && f->has_realm && f->has_nonce && f->has_uri &&
           f->has_response;
}

static bool valid_nc(const char *nc)
{
    if (!V380_ASSERT(nc != NULL)) {
        return false;
    }
    if (strlen(nc) != 8u) {
        return false;
    }
    for (size_t i = 0u; i < 8u; i++) {
        uint32_t digit = 0u;
        if (!hex_digit(nc[i], &digit)) {
            return false;
        }
    }
    return true;
}

static v380_digest_err check_digest(const v380_digest_auth *auth,
                                    const digest_fields *f, const char *method,
                                    bool with_qop)
{
    if (!V380_ASSERT(auth != NULL) || !V380_ASSERT(f != NULL) ||
        !V380_ASSERT(method != NULL)) {
        return V380_DIGEST_E_PARAM;
    }
    digest_scratch s;
    (void)memset(&s, 0, sizeof(s));
    v380_digest_err rc = V380_DIGEST_E_PARAM;
    int n = snprintf(s.ha1_in, sizeof(s.ha1_in), "%s:%s:%s", auth->user,
                     V380_DIGEST_REALM, auth->password);
    if ((n >= 0) && ((size_t)n < sizeof(s.ha1_in)) &&
        md5_hex(s.ha1_in, (size_t)n, s.ha1)) {
        n = snprintf(s.ha2_in, sizeof(s.ha2_in), "%s:%s", method, f->uri);
        if ((n >= 0) && ((size_t)n < sizeof(s.ha2_in)) &&
            md5_hex(s.ha2_in, (size_t)n, s.ha2)) {
            if (with_qop) {
                n = snprintf(s.final_in, sizeof(s.final_in),
                             "%s:%s:%s:%s:%s:%s", s.ha1, auth->nonce, f->nc,
                             f->cnonce, f->qop, s.ha2);
            } else {
                n = snprintf(s.final_in, sizeof(s.final_in), "%s:%s:%s", s.ha1,
                             auth->nonce, s.ha2);
            }
            if ((n >= 0) && ((size_t)n < sizeof(s.final_in)) &&
                md5_hex(s.final_in, (size_t)n, s.expected)) {
                rc = V380_DIGEST_E_AUTH;
                if (strlen(f->response) == V380_DIGEST_HEX_LEN) {
                    bool hex_ok = true;
                    for (size_t i = 0u; i < V380_DIGEST_HEX_LEN; i++) {
                        char c = digest_lower(f->response[i]);
                        uint32_t digit = 0u;
                        if (!hex_digit(c, &digit)) {
                            hex_ok = false;
                        }
                        s.response[i] = c;
                    }
                    if (hex_ok && (CRYPTO_memcmp(s.response, s.expected,
                                                 V380_DIGEST_HEX_LEN) == 0)) {
                        rc = V380_DIGEST_OK;
                    }
                }
            } else {
                rc = V380_DIGEST_E_CRYPTO;
            }
        } else {
            rc = V380_DIGEST_E_CRYPTO;
        }
    } else {
        rc = V380_DIGEST_E_CRYPTO;
    }
    v380_crypto_zero(&s, sizeof(s));
    return rc;
}

v380_digest_err v380_digest_verify(const v380_digest_auth *auth,
                                   const char *header, const char *method,
                                   const char *uri)
{
    if (!V380_ASSERT(auth != NULL) || !V380_ASSERT(header != NULL) ||
        !V380_ASSERT(method != NULL) || !V380_ASSERT(uri != NULL)) {
        return V380_DIGEST_E_PARAM;
    }
    if (!auth->enabled) {
        return V380_DIGEST_E_PARAM;
    }
    digest_fields f;
    if (!parse_digest_fields(header, &f)) {
        return V380_DIGEST_E_AUTH;
    }
    v380_digest_err rc = V380_DIGEST_E_AUTH;
    bool fields_ok = (!f.has_algorithm ||
                      digest_ci_eq(f.algorithm, strlen(f.algorithm), "MD5")) &&
                     (strcmp(f.username, auth->user) == 0) &&
                     (strcmp(f.realm, V380_DIGEST_REALM) == 0) &&
                     (strcmp(f.nonce, auth->nonce) == 0) &&
                     (strcmp(f.uri, uri) == 0);
    if (fields_ok) {
        if (f.has_qop) {
            if ((strcmp(f.qop, "auth") == 0) && f.has_nc && f.has_cnonce &&
                valid_nc(f.nc)) {
                rc = check_digest(auth, &f, method, true);
            }
        } else if (!f.has_nc && !f.has_cnonce) {
            rc = check_digest(auth, &f, method, false);
        }
    }
    v380_crypto_zero(&f, sizeof(f));
    return rc;
}
