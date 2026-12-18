/* SPDX-License-Identifier: GPL-2.0-only */

/* Optional HTTP/ONVIF and RTSP Digest authentication (RFC 2617/7616 MD5).
 * A single shared credential protects both listeners when configured; the
 * server keeps one random nonce per instance and verifies each request with
 * the same bounded parsing rules as the rest of the network surface. */

#ifndef V380_DIGEST_H
#define V380_DIGEST_H

#include "v380/config.h"

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#define V380_DIGEST_REALM "v380-restreamer"
#define V380_DIGEST_HEX_LEN 32u
#define V380_DIGEST_NONCE_HEX 32u
#define V380_DIGEST_HEADER_MAX 768u
#define V380_DIGEST_URI_MAX 256u

typedef enum {
    V380_DIGEST_OK = 0,
    V380_DIGEST_E_PARAM,
    V380_DIGEST_E_CRYPTO,
    V380_DIGEST_E_AUTH
} v380_digest_err;

typedef struct {
    bool enabled;
    char user[V380_CONFIG_USERNAME_MAX + 1];
    char password[V380_CONFIG_PASSWORD_MAX + 1]; /* secret; zeroize */
    char nonce[V380_DIGEST_NONCE_HEX + 1];
} v380_digest_auth;

/* Enables and initializes authentication from the configured credentials.
 * Disabled leaves the structure empty (all zero). */
[[nodiscard]] v380_digest_err v380_digest_auth_init(v380_digest_auth *auth,
                                                    bool enabled,
                                                    const char *user,
                                                    const char *password);

/* Zeroizes credentials and nonce material. */
void v380_digest_auth_zero(v380_digest_auth *auth);

/* Builds the Digest challenge value (without the header name) into out. */
[[nodiscard]] bool v380_digest_challenge(const v380_digest_auth *auth,
                                         bool with_qop, char *out,
                                         size_t out_cap, size_t *out_len);

/* Verifies an Authorization header value ("Digest ...") for method and uri.
 * Returns V380_DIGEST_OK only when the response matches the configured
 * credentials and server nonce. */
[[nodiscard]] v380_digest_err v380_digest_verify(const v380_digest_auth *auth,
                                                 const char *header,
                                                 const char *method,
                                                 const char *uri);

#endif /* V380_DIGEST_H */
