/* SPDX-License-Identifier: GPL-2.0-only */

/* libFuzzer harness for the RTSP text parser, the stream URL parser, the
 * SDP builder, and the RTP packetizer (PLAN.md sections 16 and 17, M4).
 * The input is parsed as a request head and as a stream URL, drives the
 * SDP builder through parameter-set lengths it carries, and is
 * packetized as if it were an access unit. Inputs are arbitrary bytes; no
 * real camera data is committed. Harness code is exempt from the
 * Power-of-Ten service rules. */

#include "v380/rtp.h"
#include "v380/rtsp.h"
#include "v380/sdp.h"

#include <string.h>

/* The largest access unit the harness packetizes. With 4096 NAL units at
 * the very least four bytes each it stays inside the frame layer's NAL
 * limit, so only the output capacity can stop the packetizer. */
#define FUZZ_AU_MAX 16384u
#define FUZZ_OUT_MAX (FUZZ_AU_MAX * 2u)

static uint8_t out[FUZZ_OUT_MAX];

/* Builds a description for the parsed URL, with parameter sets of
 * input-chosen lengths carved out of the input. */
static void fuzz_sdp(const uint8_t *data, size_t size, const v380_rtsp_url *url)
{
    v380_h264_cache cache;
    v380_sdp_input in;
    char name[V380_CONFIG_NAME_MAX + 1];
    char sdp[V380_SDP_MAX];
    size_t sdp_len = 0;
    if ((url->name.n == 0u) || (url->quality < 0)) {
        return;
    }
    (void)memset(&cache, 0, sizeof(cache));
    (void)memset(&in, 0, sizeof(in));
    cache.sps_len = data[0] % (V380_H264_SPS_MAX + 1u);
    cache.pps_len = data[size - 1u] % (V380_H264_PPS_MAX + 1u);
    if (cache.sps_len > size) {
        cache.sps_len = 0u;
    }
    if (cache.pps_len > size) {
        cache.pps_len = 0u;
    }
    (void)memcpy(cache.sps, data, cache.sps_len);
    (void)memcpy(cache.pps, data, cache.pps_len);
    cache.valid = (cache.sps_len > 0u) && (cache.pps_len > 0u);
    cache.profile_level_id =
        ((uint32_t)data[0] << 16u) | ((uint32_t)data[size - 1u] << 8u) | 0x1eu;
    (void)memcpy(name, url->name.s, url->name.n);
    name[url->name.n] = '\0';
    in.name = name;
    in.quality = (v380_stream_kind)url->quality;
    in.address = "192.0.2.1";
    in.h264 = &cache;
    (void)v380_sdp_build(&in, sdp, sizeof(sdp), &sdp_len);
}

/* Packetizes the input as an access unit and reports the wire size. */
static void fuzz_packetize(const uint8_t *data, size_t size, size_t limit)
{
    v380_rtp_stream s = {data[0], data[size - 1u], data[0], data[0] % 8u};
    v380_rtp_enc enc;
    v380_rtp_buf b = {out, sizeof(out), 0};
    size_t need = 0;
    v380_rtp_enc_init(&enc, data, limit);
    for (size_t guard = 0; guard < limit; guard++) {
        if (v380_rtp_next(&enc, &b, &s) != V380_RTP_STEP_PACKET) {
            break;
        }
    }
    (void)v380_rtp_au_bytes(data, limit, &need);
    (void)v380_rtp_rtcp_sr(&b, s.ssrc, s.channel, data[0], s.timestamp, 1u,
                           data[size - 1u]);
    (void)v380_rtp_rtcp_bye(&b, s.ssrc, s.channel);
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    if ((data == NULL) || (size == 0u)) {
        return 0;
    }
    v380_rtsp_request req;
    if (v380_rtsp_parse_request((const char *)data, size, V380_RTSP_HEAD_MAX,
                                &req) == V380_RTSP_REQ_OK) {
        v380_rtsp_url url;
        if (v380_rtsp_parse_url(req.url, &url)) {
            fuzz_sdp(data, size, &url);
        }
    }
    fuzz_packetize(data, size, (size > FUZZ_AU_MAX) ? FUZZ_AU_MAX : size);
    return 0;
}
