/* SPDX-License-Identifier: GPL-2.0-only */

/* Session description of one camera stream (PLAN.md section 11.3). */

#include "v380/sdp.h"

#include "v380/assert.h"
#include "v380/util.h"

#include <stdio.h>
#include <string.h>

/* "a=fmtp:96 ..." line: the prefix, two base64 parameter sets, CRLF. */
#define V380_SDP_FMTP_MAX 384u
#define V380_SDP_SPS64_MAX 192u
#define V380_SDP_PPS64_MAX 96u

/* Builds the a=fmtp line; parameter sets appear only when the cache
 * holds both of them (PLAN.md section 11.3). */
static bool build_fmtp(const v380_h264_cache *cache, char *out, size_t cap,
                       size_t *out_len)
{
    if (!V380_ASSERT(out != NULL) || !V380_ASSERT(out_len != NULL)) {
        return false;
    }
    bool have = (cache != NULL) && cache->valid;
    if (have && !V380_ASSERT((cache->sps_len > 0u) &&
                             (cache->sps_len <= V380_H264_SPS_MAX) &&
                             (cache->pps_len > 0u) &&
                             (cache->pps_len <= V380_H264_PPS_MAX))) {
        return false;
    }
    char sps64[V380_SDP_SPS64_MAX];
    char pps64[V380_SDP_PPS64_MAX];
    size_t sps_len = 0;
    size_t pps_len = 0;
    if (have && (!v380_util_base64(cache->sps, cache->sps_len, sps64,
                                   sizeof(sps64), &sps_len) ||
                 !v380_util_base64(cache->pps, cache->pps_len, pps64,
                                   sizeof(pps64), &pps_len))) {
        return false;
    }
    int n = 0;
    if (have) {
        n = snprintf(out, cap,
                     "a=fmtp:%u packetization-mode=1;profile-level-id="
                     "%06x;sprop-parameter-sets=%.*s,%.*s\r\n",
                     V380_RTP_PT_H264, (unsigned)cache->profile_level_id,
                     (int)sps_len, sps64, (int)pps_len, pps64);
    } else {
        n = snprintf(out, cap, "a=fmtp:%u packetization-mode=1\r\n",
                     V380_RTP_PT_H264);
    }
    if (!V380_ASSERT((n >= 0) && ((size_t)n < cap))) {
        return false;
    }
    *out_len = (size_t)n;
    return true;
}

/* The audio track (PLAN.md section 11.3): payload type 8, G.711 A-law,
 * 8 kHz mono, in 20 ms packets. */
static const char v380_sdp_audio[] =
    "m=audio 0 RTP/AVP 8\r\n"
    "a=rtpmap:8 PCMA/8000/1\r\n"
    "a=ptime:20\r\n"
    "a=control:trackID=1\r\n";

bool v380_sdp_build(const v380_sdp_input *in, char *out, size_t cap,
                    size_t *out_len)
{
    if (!V380_ASSERT(in != NULL) || !V380_ASSERT(out != NULL) ||
        !V380_ASSERT(out_len != NULL) || !V380_ASSERT(cap > 0u) ||
        !V380_ASSERT(in->name != NULL) || !V380_ASSERT(in->address != NULL) ||
        !V380_ASSERT(strlen(in->name) <= V380_CONFIG_NAME_MAX) ||
        !V380_ASSERT((in->quality == V380_STREAM_SD) ||
                     (in->quality == V380_STREAM_HD))) {
        return false;
    }
    char fmtp[V380_SDP_FMTP_MAX];
    size_t fmtp_len = 0;
    if (!build_fmtp(in->h264, fmtp, sizeof(fmtp), &fmtp_len)) {
        return false;
    }
    const char *family = in->ipv6 ? "IP6" : "IP4";
    int n =
        snprintf(out, cap,
                 "v=0\r\n"
                 "o=- 0 0 IN %s %s\r\n"
                 "s=%s %s\r\n"
                 "c=IN %s %s\r\n"
                 "t=0 0\r\n"
                 "a=control:*\r\n"
                 "a=range:npt=0-\r\n"
                 "m=video 0 RTP/AVP %u\r\n"
                 "a=rtpmap:%u H264/90000\r\n"
                 "%.*s"
                 "a=control:trackID=0\r\n"
                 "%s",
                 family, in->address, in->name, v380_stream_name(in->quality),
                 family, in->address, V380_RTP_PT_H264, V380_RTP_PT_H264,
                 (int)fmtp_len, fmtp, in->audio ? v380_sdp_audio : "");
    if (!V380_ASSERT((n >= 0) && ((size_t)n < cap))) {
        return false;
    }
    *out_len = (size_t)n;
    return true;
}
