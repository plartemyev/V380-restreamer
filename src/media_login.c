/* SPDX-License-Identifier: GPL-2.0-only */

/* Media login packet layer (docs/PROTOCOL.md sections 5 and 6): the
 * 256-byte cmd 301 request, the 32-byte cmd 401 response with its optional
 * 6-byte all-zero ack, the 256-byte cmd 303 stream start, and the 16-byte
 * sound/audio-enable command sent after it. Pure packet functions; no
 * sockets, no timers. */

#include "v380/media_login.h"

#include "v380/assert.h"
#include "v380/endian.h"

#include <string.h>

v380_media_err v380_media_build_request(uint32_t device_id, uint32_t ticket,
                                        v380_stream_kind quality,
                                        uint8_t out[V380_MEDIA_REQ_SIZE])
{
    if (!V380_ASSERT(out != NULL) ||
        !V380_ASSERT((quality == V380_STREAM_SD) ||
                     (quality == V380_STREAM_HD))) {
        return V380_MEDIA_E_PARAM;
    }
    (void)memset(out, 0, V380_MEDIA_REQ_SIZE);
    v380_wr_le32(out + 0, 301u);
    v380_wr_le32(out + 4, device_id);
    /* +8: reserved zero. */
    v380_wr_le16(out + 12, V380_MEDIA_FPS_REQUESTED);
    v380_wr_le32(out + 14, ticket);
    /* +18: reserved zero. The selector does not gate audio: it is sent for
     * app parity only (docs/PROTOCOL.md section 5). */
    v380_wr_le32(out + 22, V380_MEDIA_AUDIO_SELECTOR);
    v380_wr_le32(out + 26, (uint32_t)quality);
    /* Flag triple from the tested capture (docs/PROTOCOL.md section 5). */
    out[30] = 0x01u;
    out[31] = 0x01u;
    out[32] = 0x01u;
    return V380_MEDIA_E_OK;
}

/* Parses the 32-byte cmd 401 response at buf into *resp. */
static void parse_401(const uint8_t *buf, v380_media_response *resp)
{
    resp->result = v380_rd_le32(buf + 4);
    resp->fps = v380_rd_le16(buf + 8);
    resp->width = v380_rd_le32(buf + 10);
    resp->height = v380_rd_le32(buf + 14);
    resp->max_packet = v380_rd_le32(buf + 18);
    resp->audio_freq_code = buf[22];
    resp->audio_bits = buf[23];
    resp->audio_channels = buf[24];
}

/* True when len is at least 32 and the leading command is 401. */
static bool leads_with_401(const uint8_t *buf, size_t len)
{
    return (len >= V380_MEDIA_RESP_SIZE) &&
           (v380_rd_le32(buf + 0) == 401u);
}

/* True when bytes 0..5 are the all-zero ack candidate. */
static bool ack_prefix_zeroed(const uint8_t *buf)
{
    for (size_t i = 0; i < V380_MEDIA_ACK_SIZE; i++) {
        if (buf[i] != 0u) {
            return false;
        }
    }
    return true;
}

v380_media_err v380_media_parse_response(const uint8_t *buf, size_t len,
                                         v380_media_response *resp,
                                         size_t *consumed)
{
    if (!V380_ASSERT(buf != NULL) || !V380_ASSERT(resp != NULL) ||
        !V380_ASSERT(consumed != NULL)) {
        return V380_MEDIA_E_PARAM;
    }
    if (len < V380_MEDIA_RESP_SIZE) {
        return V380_MEDIA_E_SHORT;
    }
    if (leads_with_401(buf, len)) {
        parse_401(buf, resp);
        *consumed = 0;
        return V380_MEDIA_E_OK;
    }
    /* The first 4 bytes are not cmd 401: either the ack precedes it (then
     * the full 38 bytes must have arrived) or the stream is invalid. */
    if (len < V380_MEDIA_MAX_RX) {
        return V380_MEDIA_E_SHORT;
    }
    if (!ack_prefix_zeroed(buf) ||
        (v380_rd_le32(buf + V380_MEDIA_ACK_SIZE) != 401u)) {
        return V380_MEDIA_E_PARSE;
    }
    parse_401(buf + V380_MEDIA_ACK_SIZE, resp);
    *consumed = V380_MEDIA_ACK_SIZE;
    return V380_MEDIA_E_OK;
}

v380_media_err v380_media_build_start(uint8_t out[V380_MEDIA_REQ_SIZE])
{
    if (!V380_ASSERT(out != NULL)) {
        return V380_MEDIA_E_PARAM;
    }
    (void)memset(out, 0, V380_MEDIA_REQ_SIZE);
    v380_wr_le32(out + 0, 303u);
    v380_wr_le32(out + 4, V380_MEDIA_START_TOKEN);
    return V380_MEDIA_E_OK;
}

void v380_media_build_audio_enable(bool audio_on,
                                   uint8_t out[V380_MEDIA_CMD_SIZE])
{
    if (!V380_ASSERT(out != NULL)) {
        return;
    }
    (void)memset(out, 0, V380_MEDIA_CMD_SIZE);
    v380_wr_le32(out + 0, V380_MEDIA_CMD_AUDIO);
    /* +4: channel 0. */
    v380_wr_le16(out + 8,
                 audio_on ? V380_MEDIA_AUDIO_ON : V380_MEDIA_AUDIO_OFF);
}
