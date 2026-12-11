/* SPDX-License-Identifier: GPL-2.0-only */

/* cmd 1167/1168 implementation (docs/PROTOCOL.md section 3). Fixed-offset
 * layout over caller-owned buffers; no I/O, no dynamic allocation
 * (rule 3), every loop bounded by buffer constants (rule 2). */

#include "v380/auth.h"
#include "v380/assert.h"
#include "v380/crypto.h"
#include "v380/endian.h"

#include <string.h>

#define V380_AUTH_CMD_LOGIN 1167u
#define V380_AUTH_CMD_LOGIN_RESP 1168u
#define V380_AUTH_LOGIN_TYPE 120u
#define V380_AUTH_LOGIN_FLAG 0x1fu
#define V380_AUTH_LOGIN_SUBTYPE 1u /* tested LAN client sub-type */
/* Legacy envelope key shared with the camera firmware (PROTOCOL section
 * 3.1); public by protocol design. Stored NUL-terminated to satisfy the
 * C23 exact-size initializer rules; only the first 16 bytes are used. */
static const char v380_auth_envelope_key[V380_AUTH_KEY_LEN + 1] =
    "macrovideo+*#!^@";

static const char *const v380_auth_class_names[] = {
    "ok",
    "invalid_username",
    "invalid_password",
    "invalid_device",
    "camera_specific",
};

v380_auth_class v380_auth_classify(uint32_t result)
{
    switch (result) {
    case V380_AUTH_RESULT_OK:
        return V380_AUTH_CLASS_OK;
    case V380_AUTH_RESULT_BAD_USER:
        return V380_AUTH_CLASS_REJECT_USER;
    case V380_AUTH_RESULT_BAD_PASSWORD:
        return V380_AUTH_CLASS_REJECT_PASSWORD;
    case V380_AUTH_RESULT_BAD_DEVICE:
        return V380_AUTH_CLASS_REJECT_DEVICE;
    default:
        return V380_AUTH_CLASS_OTHER;
    }
}

const char *v380_auth_class_name(v380_auth_class cls)
{
    if (!V380_ASSERT((cls >= V380_AUTH_CLASS_OK) &&
                     (cls <= V380_AUTH_CLASS_OTHER))) {
        return "unknown";
    }
    return v380_auth_class_names[(size_t)cls];
}

v380_auth_err v380_auth_build_envelope(const char *password, size_t pw_len,
                                       const uint8_t random_key[16],
                                       uint8_t envelope[V380_AUTH_ENVELOPE_LEN])
{
    if (!V380_ASSERT(password != NULL) || !V380_ASSERT(random_key != NULL) ||
        !V380_ASSERT(envelope != NULL)) {
        return V380_AUTH_E_PARAM;
    }
    if ((pw_len == 0) || (pw_len > V380_AUTH_CT_LEN)) {
        return V380_AUTH_E_PARAM;
    }
    /* The ct buffer is local so out and random_key may alias safely. */
    uint8_t block[V380_AUTH_CT_LEN];
    uint8_t fixed_ct[V380_AUTH_CT_LEN];
    uint8_t ct[V380_AUTH_CT_LEN];
    (void)memset(block, 0, sizeof(block));
    (void)memcpy(block, password, pw_len);
    v380_auth_err rc = V380_AUTH_E_OK;
    if (v380_crypto_aes128_ecb_encrypt(
            (const uint8_t *)v380_auth_envelope_key, block, sizeof(block),
            fixed_ct) != V380_CRYPTO_OK) {
        rc = V380_AUTH_E_LIB;
    }
    if ((rc == V380_AUTH_E_OK) &&
        (v380_crypto_aes128_ecb_encrypt(random_key, fixed_ct,
                                        sizeof(fixed_ct), ct) !=
         V380_CRYPTO_OK)) {
        rc = V380_AUTH_E_LIB;
    }
    if (rc == V380_AUTH_E_OK) {
        (void)memcpy(envelope, random_key, V380_AUTH_KEY_LEN);
        (void)memcpy(envelope + V380_AUTH_KEY_LEN, ct, V380_AUTH_CT_LEN);
    }
    v380_crypto_zero(block, sizeof(block));
    v380_crypto_zero(fixed_ct, sizeof(fixed_ct));
    v380_crypto_zero(ct, sizeof(ct));
    return rc;
}

v380_auth_err v380_auth_build_request(uint32_t device_id, const char *username,
                                      const uint8_t envelope[V380_AUTH_ENVELOPE_LEN],
                                      uint8_t out[V380_AUTH_REQ_SIZE])
{
    if (!V380_ASSERT(username != NULL) || !V380_ASSERT(envelope != NULL) ||
        !V380_ASSERT(out != NULL)) {
        return V380_AUTH_E_PARAM;
    }
    size_t ulen = strlen(username);
    if ((ulen == 0) || (ulen > V380_AUTH_USERNAME_LEN)) {
        return V380_AUTH_E_PARAM;
    }
    (void)memset(out, 0, V380_AUTH_REQ_SIZE);
    v380_wr_le32(out + 0, V380_AUTH_CMD_LOGIN);
    v380_wr_le32(out + 4, V380_AUTH_LOGIN_TYPE);
    out[8] = V380_AUTH_LOGIN_FLAG;
    v380_wr_le32(out + 9, V380_AUTH_LOGIN_SUBTYPE);
    v380_wr_le32(out + 13, device_id);
    /* Offset 17: 32-byte ASCII timestamp; zeros are accepted by the camera
     * (docs/PROTOCOL.md section 3.1: "optional/zero in some clients"). */
    (void)memcpy(out + 49, username, ulen); /* zero-padded to 32 bytes */
    (void)memcpy(out + 81, envelope, V380_AUTH_ENVELOPE_LEN);
    return V380_AUTH_E_OK;
}

/* Decodes the 32-byte capability/settings block (docs/PROTOCOL.md section
 * 3.2, offsets relative to the block start at 71). */
static void decode_caps(const uint8_t block[V380_AUTH_CAPS_LEN],
                        v380_auth_caps *caps)
{
    caps->light_bits = (uint8_t)(block[7] & 3u);
    caps->voice = block[8];
    caps->starlight = block[9];
    caps->motion_tracking = block[10];
    caps->sensitivity = block[11];
    caps->zoom = block[12];
    caps->topology = block[13];
    caps->ptz_type = block[14];
    caps->battery = block[15];
    caps->frequency = block[16];
    caps->thermal = block[17];
    caps->ptz_type2 = block[18];
    caps->channels = 0;
    caps->audio = false;
    caps->video = false;
    caps->speak = false;
    caps->ptz = false;
    caps->reverse = false;
    caps->ptz_x = false;
    caps->ptz_x_count = 0;
}

v380_auth_err v380_auth_parse_response(const uint8_t in[V380_AUTH_RESP_SIZE],
                                       v380_auth_response *out)
{
    if (!V380_ASSERT(in != NULL) || !V380_ASSERT(out != NULL)) {
        return V380_AUTH_E_PARAM;
    }
    if (v380_rd_le32(in + 0) != V380_AUTH_CMD_LOGIN_RESP) {
        return V380_AUTH_E_PARSE;
    }
    out->result = v380_rd_le32(in + 4);
    out->value = v380_rd_le32(in + 8);
    out->device_version = in[12];
    out->ticket = v380_rd_le32(in + 13);
    out->session = v380_rd_le32(in + 17);
    out->device_type = in[21];
    out->camera_type = in[22];
    out->vendor = v380_rd_le16(in + 23);
    out->domain_exists = in[25] != 0;
    /* Offset 26 is reserved (0); the 32-byte domain spans offsets 27..58
     * (docs/PROTOCOL.md section 3.2). */
    (void)memcpy(out->domain, in + 27, V380_AUTH_DOMAIN_LEN);
    out->domain[V380_AUTH_DOMAIN_LEN] = '\0';
    out->device_id = v380_rd_le32(in + 59);
    v380_auth_caps caps;
    (void)memset(&caps, 0, sizeof(caps));
    decode_caps(in + 71, &caps);
    caps.channels = in[63];
    caps.audio = in[64] != 0;
    caps.video = in[65] != 0;
    caps.speak = in[66] != 0;
    caps.ptz = in[67] != 0;
    caps.reverse = in[68] != 0;
    caps.ptz_x = in[69] != 0;
    caps.ptz_x_count = in[70];
    out->caps = caps;
    return V380_AUTH_E_OK;
}
