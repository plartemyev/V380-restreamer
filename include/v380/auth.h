/* SPDX-License-Identifier: GPL-2.0-only */

/* Authentication: cmd 1167 request / cmd 1168 response (docs/PROTOCOL.md
 * section 3, PLAN.md section 8 step 1). The module builds the password
 * envelope, lays out the 520-byte request, parses the 256-byte response,
 * decodes capabilities, and classifies result codes. It performs no I/O;
 * the camera state machine drives it. */

#ifndef V380_AUTH_H
#define V380_AUTH_H

#include <stddef.h>
#include <stdint.h>

#define V380_AUTH_REQ_SIZE 520
#define V380_AUTH_RESP_SIZE 256
/* Random ASCII key carried in the clear at request offset 81. */
#define V380_AUTH_KEY_LEN 16
/* Encrypted password block at request offset 97. */
#define V380_AUTH_CT_LEN 48
#define V380_AUTH_ENVELOPE_LEN (V380_AUTH_KEY_LEN + V380_AUTH_CT_LEN)
#define V380_AUTH_USERNAME_LEN 32
#define V380_AUTH_DOMAIN_LEN 32
#define V380_AUTH_CAPS_LEN 32

/* Result codes (docs/PROTOCOL.md section 3.2). */
#define V380_AUTH_RESULT_OK 1001u
#define V380_AUTH_RESULT_BAD_USER 1011u
#define V380_AUTH_RESULT_BAD_PASSWORD 1012u
#define V380_AUTH_RESULT_BAD_DEVICE 1018u
/* Media encryption applies only when device_version > 30; version 30 and older
 * send plaintext media payloads (docs/PROTOCOL.md section 7.3). */
#define V380_AUTH_PLAINTEXT_VERSION_MAX 30u

typedef enum {
    V380_AUTH_E_OK = 0,
    V380_AUTH_E_PARAM,
    V380_AUTH_E_LIB,  /* underlying crypto failure */
    V380_AUTH_E_PARSE /* response does not start with cmd 1168 */
} v380_auth_err;

typedef struct {
    uint8_t channels;
    bool audio;
    bool video;
    bool speak;
    bool ptz;
    bool reverse;
    bool ptz_x;
    uint8_t ptz_x_count;
    /* Capability/settings block (offsets 71..102), decoded fields. */
    uint8_t light_bits;      /* byte 7, value & 3 */
    uint8_t voice;           /* byte 8 */
    uint8_t starlight;       /* byte 9 */
    uint8_t motion_tracking; /* byte 10 */
    uint8_t sensitivity;     /* byte 11 */
    uint8_t zoom;            /* byte 12 */
    uint8_t topology;        /* byte 13 */
    uint8_t ptz_type;        /* byte 14 */
    uint8_t battery;         /* byte 15 */
    uint8_t frequency;       /* byte 16 */
    uint8_t thermal;         /* byte 17 */
    uint8_t ptz_type2;       /* byte 18 */
} v380_auth_caps;

typedef struct {
    uint32_t result;
    uint32_t value;
    uint8_t device_version;
    uint32_t ticket;  /* opaque; never logged */
    uint32_t session; /* opaque; reserved for later stages, unused in v1 */
    uint8_t device_type;
    uint8_t camera_type;
    uint16_t vendor;
    bool domain_exists;
    char domain[V380_AUTH_DOMAIN_LEN + 1];
    uint32_t device_id;
    v380_auth_caps caps;
} v380_auth_response;

typedef enum {
    V380_AUTH_CLASS_OK = 0,
    V380_AUTH_CLASS_REJECT_USER,
    V380_AUTH_CLASS_REJECT_PASSWORD,
    V380_AUTH_CLASS_REJECT_DEVICE,
    V380_AUTH_CLASS_OTHER
} v380_auth_class;

/* Builds envelope = random_key || AES128(random_key, AES128(fixed_key,
 * zero-padded 48-byte password)) (docs/PROTOCOL.md section 3.1). pw_len must
 * be at most 48 (config validation enforces this); random_key must be 16
 * printable ASCII bytes. */
[[nodiscard]] v380_auth_err v380_auth_build_envelope(
    const char *password, size_t pw_len, const uint8_t random_key[16],
    uint8_t envelope[V380_AUTH_ENVELOPE_LEN]);

/* Lays out the 520-byte cmd 1167 request: zero timestamp field, zero-padded
 * username, envelope at offset 81. username is at most 32 bytes (config
 * bound). */
[[nodiscard]] v380_auth_err v380_auth_build_request(
    uint32_t device_id, const char *username,
    const uint8_t envelope[V380_AUTH_ENVELOPE_LEN],
    uint8_t out[V380_AUTH_REQ_SIZE]);

/* Parses the 256-byte cmd 1168 response. Fails with V380_AUTH_E_PARSE when
 * the leading command is not 1168. */
[[nodiscard]] v380_auth_err v380_auth_parse_response(
    const uint8_t in[V380_AUTH_RESP_SIZE], v380_auth_response *out);

/* Maps a wire result code to its classification. */
v380_auth_class v380_auth_classify(uint32_t result);

/* Stable snake_case name for log fields ("ok", "invalid_username", ...). */
const char *v380_auth_class_name(v380_auth_class cls);

#endif /* V380_AUTH_H */
