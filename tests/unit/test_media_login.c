/* SPDX-License-Identifier: GPL-2.0-only */

/* Media login unit tests (PLAN.md sections 8, 17; docs/PROTOCOL.md
 * sections 5 and 6): cmd 301 request layout, cmd 401 response parsing with
 * and without the optional 6-byte zero ack, short-read handling, the cmd 303
 * stream-start layout, and the sound/audio-enable command. All inputs are
 * synthetic; no real device data. */

#include "test_util.h"
#include "v380/endian.h"
#include "v380/media_login.h"

#include <string.h>

/* Builds a synthetic 32-byte cmd 401 response with distinctive fields. */
static void build_response(uint8_t *r)
{
    (void)memset(r, 0, V380_MEDIA_RESP_SIZE);
    v380_wr_le32(r + 0, 401u);
    v380_wr_le32(r + 4, V380_MEDIA_RESULT_OK);
    v380_wr_le16(r + 8, 20u);
    v380_wr_le32(r + 10, 1280u);
    v380_wr_le32(r + 14, 720u);
    v380_wr_le32(r + 18, 1400u);
    r[22] = 1u; /* audio frequency code */
    r[23] = 16u; /* audio bits: not the 8-bit A-law payload width */
    r[24] = 1u; /* audio channels */
    r[25] = 0x55u; /* reserved must be ignored */
}

static int request_layout(void)
{
    uint8_t req[V380_MEDIA_REQ_SIZE];
    (void)memset(req, 0xa5, sizeof(req)); /* catch missed zeroing */
    CHECK(v380_media_build_request(12345u, 0xaabbccddu, V380_STREAM_HD,
                                   req) == V380_MEDIA_E_OK);
    CHECK(v380_rd_le32(req + 0) == 301u);
    CHECK(v380_rd_le32(req + 4) == 12345u);
    CHECK(v380_rd_le32(req + 8) == 0u); /* reserved */
    CHECK(v380_rd_le16(req + 12) == V380_MEDIA_FPS_REQUESTED);
    CHECK(v380_rd_le32(req + 14) == 0xaabbccddu);
    CHECK(v380_rd_le32(req + 18) == 0u); /* reserved */
    /* The selector is the app's 0x1000 for app parity: it does not gate
     * audio (docs/PROTOCOL.md section 5). */
    CHECK(v380_rd_le32(req + 22) == V380_MEDIA_AUDIO_SELECTOR);
    CHECK(V380_MEDIA_AUDIO_SELECTOR == 0x1000u);
    CHECK(v380_rd_le32(req + 26) == 1u); /* HD */
    CHECK(req[30] == 0x01u);
    CHECK(req[31] == 0x01u);
    CHECK(req[32] == 0x01u);
    for (size_t i = 33; i < V380_MEDIA_REQ_SIZE; i++) {
        CHECK(req[i] == 0);
    }

    /* SD quality carries the same selector. */
    CHECK(v380_media_build_request(1u, 2u, V380_STREAM_SD, req) ==
          V380_MEDIA_E_OK);
    CHECK(v380_rd_le32(req + 22) == V380_MEDIA_AUDIO_SELECTOR);
    CHECK(v380_rd_le32(req + 26) == 0u);

    /* Parameter validation. */
    CHECK(v380_media_build_request(1u, 2u, (v380_stream_kind)9, req) ==
          V380_MEDIA_E_PARAM);
    CHECK(v380_media_build_request(1u, 2u, V380_STREAM_SD, NULL) ==
          V380_MEDIA_E_PARAM);
    return 0;
}

static int response_parse_no_ack(void)
{
    uint8_t r[V380_MEDIA_MAX_RX];
    build_response(r);
    v380_media_response resp;
    size_t consumed = 99u;
    CHECK(v380_media_parse_response(r, V380_MEDIA_RESP_SIZE, &resp,
                                    &consumed) == V380_MEDIA_E_OK);
    CHECK(consumed == 0u);
    CHECK(resp.result == V380_MEDIA_RESULT_OK);
    CHECK(resp.fps == 20u);
    CHECK(resp.width == 1280u);
    CHECK(resp.height == 720u);
    CHECK(resp.max_packet == 1400u);
    CHECK(resp.audio_freq_code == 1u);
    CHECK(resp.audio_bits == 16u);
    CHECK(resp.audio_channels == 1u);

    /* A failure result is parsed, not rejected. */
    build_response(r);
    v380_wr_le32(r + 4, 1002u);
    CHECK(v380_media_parse_response(r, V380_MEDIA_RESP_SIZE, &resp,
                                    &consumed) == V380_MEDIA_E_OK);
    CHECK(resp.result == 1002u);

    /* Parameter validation. */
    CHECK(v380_media_parse_response(NULL, V380_MEDIA_RESP_SIZE, &resp,
                                    &consumed) == V380_MEDIA_E_PARAM);
    CHECK(v380_media_parse_response(r, V380_MEDIA_RESP_SIZE, NULL,
                                    &consumed) == V380_MEDIA_E_PARAM);
    CHECK(v380_media_parse_response(r, V380_MEDIA_RESP_SIZE, &resp,
                                    NULL) == V380_MEDIA_E_PARAM);
    return 0;
}

static int response_parse_with_ack(void)
{
    uint8_t r[V380_MEDIA_MAX_RX];
    (void)memset(r, 0, sizeof(r));
    build_response(r + V380_MEDIA_ACK_SIZE);
    v380_media_response resp;
    size_t consumed = 0u;
    CHECK(v380_media_parse_response(r, V380_MEDIA_MAX_RX, &resp,
                                    &consumed) == V380_MEDIA_E_OK);
    CHECK(consumed == V380_MEDIA_ACK_SIZE);
    CHECK(resp.result == V380_MEDIA_RESULT_OK);
    CHECK(resp.width == 1280u);
    return 0;
}

static int response_short_reads(void)
{
    uint8_t r[V380_MEDIA_MAX_RX];
    (void)memset(r, 0, sizeof(r));
    build_response(r);
    v380_media_response resp;
    size_t consumed = 0u;

    /* Without an ack the parse is decided as soon as 32 bytes arrived. */
    for (size_t n = 0; n < V380_MEDIA_RESP_SIZE; n++) {
        CHECK(v380_media_parse_response(r, n, &resp, &consumed) ==
              V380_MEDIA_E_SHORT);
    }
    CHECK(v380_media_parse_response(r, V380_MEDIA_RESP_SIZE, &resp,
                                    &consumed) == V380_MEDIA_E_OK);

    /* With an ack the parse needs the full 38 bytes: a leading non-401
     * command cannot be classified before 38. */
    (void)memset(r, 0, sizeof(r));
    build_response(r + V380_MEDIA_ACK_SIZE);
    for (size_t n = V380_MEDIA_RESP_SIZE; n < V380_MEDIA_MAX_RX; n++) {
        CHECK(v380_media_parse_response(r, n, &resp, &consumed) ==
              V380_MEDIA_E_SHORT);
    }
    CHECK(v380_media_parse_response(r, V380_MEDIA_MAX_RX, &resp,
                                    &consumed) == V380_MEDIA_E_OK);
    return 0;
}

static int response_rejects_garbage(void)
{
    uint8_t r[V380_MEDIA_MAX_RX];
    v380_media_response resp;
    size_t consumed = 0u;

    /* 38 bytes whose first 4 are not 401 and whose ack prefix is not all
     * zero: parse error. */
    (void)memset(r, 0, sizeof(r));
    build_response(r + V380_MEDIA_ACK_SIZE);
    r[0] = 0x7fu; /* a frame header magic, not a zero ack */
    CHECK(v380_media_parse_response(r, V380_MEDIA_MAX_RX, &resp,
                                    &consumed) == V380_MEDIA_E_PARSE);

    /* 38 bytes with a zero ack prefix but the wrong command after it. */
    (void)memset(r, 0, sizeof(r));
    build_response(r + V380_MEDIA_ACK_SIZE);
    v380_wr_le32(r + V380_MEDIA_ACK_SIZE, 400u);
    CHECK(v380_media_parse_response(r, V380_MEDIA_MAX_RX, &resp,
                                    &consumed) == V380_MEDIA_E_PARSE);

    /* 32 bytes of a wrong command: not decidable yet (may still be an ack
     * prefix), so SHORT - and a hard PARSE only at 38 bytes. */
    (void)memset(r, 0, sizeof(r));
    v380_wr_le32(r + 0, 1168u);
    CHECK(v380_media_parse_response(r, V380_MEDIA_RESP_SIZE, &resp,
                                    &consumed) == V380_MEDIA_E_SHORT);
    CHECK(v380_media_parse_response(r, V380_MEDIA_MAX_RX, &resp,
                                    &consumed) == V380_MEDIA_E_PARSE);
    return 0;
}

static int start_layout(void)
{
    uint8_t req[V380_MEDIA_REQ_SIZE];
    (void)memset(req, 0xa5, sizeof(req)); /* catch missed zeroing */
    CHECK(v380_media_build_start(req) == V380_MEDIA_E_OK);
    CHECK(v380_rd_le32(req + 0) == 303u);
    CHECK(v380_rd_le32(req + 4) == V380_MEDIA_START_TOKEN);
    CHECK(v380_rd_le32(req + 4) == 0x00003001u);
    for (size_t i = 8; i < V380_MEDIA_REQ_SIZE; i++) {
        CHECK(req[i] == 0);
    }
    CHECK(v380_media_build_start(NULL) == V380_MEDIA_E_PARAM);
    return 0;
}

/* Sound/audio-enable command (docs/PROTOCOL.md section 6): 0x2101, channel 0,
 * audio mode at +8, zero elsewhere. The service sends "on" for audio = on. */
static int audio_enable_layout(void)
{
    uint8_t on[V380_MEDIA_CMD_SIZE];
    uint8_t off[V380_MEDIA_CMD_SIZE];
    (void)memset(on, 0xa5, sizeof(on));
    (void)memset(off, 0xa5, sizeof(off)); /* catch missed zeroing */
    v380_media_build_audio_enable(true, on);
    v380_media_build_audio_enable(false, off);
    static const uint8_t exp_on[V380_MEDIA_CMD_SIZE] = {
        0x01, 0x21, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x01, 0x10, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00};
    static const uint8_t exp_off[V380_MEDIA_CMD_SIZE] = {
        0x01, 0x21, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x10, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00};
    CHECK(memcmp(on, exp_on, sizeof(on)) == 0);
    CHECK(memcmp(off, exp_off, sizeof(off)) == 0);
    return 0;
}

int main(void)
{
    RUN(request_layout);
    RUN(response_parse_no_ack);
    RUN(response_parse_with_ack);
    RUN(response_short_reads);
    RUN(response_rejects_garbage);
    RUN(start_layout);
    RUN(audio_enable_layout);
    return test_report();
}
