/* SPDX-License-Identifier: GPL-2.0-only */

/* Audio frame layer (docs/PROTOCOL.md sections 7.2, 8; PLAN.md section
 * 10.3): media-header skip, contiguous AES-128-ECB decryption, the A-law
 * payload length rules, and the 20 ms packet count. No allocation, no I/O;
 * the camera module owns the buffer and the cipher context. */

#include "v380/audio.h"

#include "v380/assert.h"

#include <string.h>

/* Bytes of an AES block: only whole blocks are ciphertext. */
#define V380_AUDIO_BLOCK 16u

/* Parses the 16-byte media header and records whole 20 ms PCMA packets for a
 * plaintext or already-decrypted payload. */
static v380_audio_err audio_finish(const uint8_t *data, size_t len,
                                   size_t payload_bytes, v380_audio_frame *out)
{
    if (!V380_ASSERT(data != NULL) || !V380_ASSERT(out != NULL)) {
        return V380_AUDIO_E_PARAM;
    }
    v380_frame_err frc = v380_frame_media_header(data, len, &out->header);
    if (frc != V380_FRAME_OK) {
        return V380_AUDIO_E_MALFORMED;
    }
    size_t usable =
        payload_bytes - (payload_bytes % (size_t)V380_AUDIO_PACKET_BYTES);
    out->data = data + V380_FRAME_MEDIA_HEADER_SIZE;
    out->packets = usable / (size_t)V380_AUDIO_PACKET_BYTES;
    return V380_AUDIO_OK;
}

v380_audio_err v380_audio_decode(v380_crypto_ecb *ecb, uint8_t *data,
                                 size_t len, v380_audio_frame *out)
{
    if (!V380_ASSERT(ecb != NULL) || !V380_ASSERT(data != NULL) ||
        !V380_ASSERT(out != NULL)) {
        return V380_AUDIO_E_PARAM;
    }
    (void)memset(out, 0, sizeof(*out));
    if (len > (size_t)V380_AUDIO_FRAME_MAX) {
        return V380_AUDIO_E_OVERSIZE;
    }
    if (len < (size_t)V380_AUDIO_FRAME_MIN) {
        return V380_AUDIO_E_MALFORMED;
    }
    size_t payload = len - (size_t)V380_FRAME_MEDIA_HEADER_SIZE;
    size_t blocks = payload - (payload % (size_t)V380_AUDIO_BLOCK);
    v380_crypto_err crc =
        v380_crypto_ecb_decrypt(ecb, data + V380_FRAME_MEDIA_HEADER_SIZE,
                                blocks);
    if (crc != V380_CRYPTO_OK) {
        return V380_AUDIO_E_CRYPTO;
    }
    return audio_finish(data, len, blocks, out);
}

v380_audio_err v380_audio_decode_plain(const uint8_t *data, size_t len,
                                       v380_audio_frame *out)
{
    if (!V380_ASSERT(data != NULL) || !V380_ASSERT(out != NULL)) {
        return V380_AUDIO_E_PARAM;
    }
    (void)memset(out, 0, sizeof(*out));
    if (len > (size_t)V380_AUDIO_FRAME_MAX) {
        return V380_AUDIO_E_OVERSIZE;
    }
    if (len < (size_t)V380_AUDIO_FRAME_MIN) {
        return V380_AUDIO_E_MALFORMED;
    }
    size_t payload = len - (size_t)V380_FRAME_MEDIA_HEADER_SIZE;
    return audio_finish(data, len, payload, out);
}
