/* SPDX-License-Identifier: GPL-2.0-only */

/* SDP generation unit tests (PLAN.md sections 11.3 and 17): the H.264
 * video track, sprop-parameter-sets and profile-level-id when the SPS/PPS
 * cache is valid, and the in-band form when it is not. */

#include "test_util.h"
#include "v380/sdp.h"

#include <string.h>

static const uint8_t sps[] = {0x67, 0x42, 0xc0, 0x0c, 0xa6};
static const uint8_t pps[] = {0x68, 0xc8, 0x42};

static void fill_input(v380_sdp_input *in, const v380_h264_cache *cache)
{
    (void)memset(in, 0, sizeof(*in));
    in->name = "front";
    in->quality = V380_STREAM_HD;
    in->address = "192.0.2.1";
    in->h264 = cache;
}

/* Without parameter sets the description omits sprop (the sets then
 * travel in-band) and offers a single video track. */
static int without_parameter_sets(void)
{
    v380_sdp_input in;
    char out[V380_SDP_MAX];
    size_t n = 0;
    fill_input(&in, NULL);
    CHECK(v380_sdp_build(&in, out, sizeof(out), &n));
    CHECK(n == strlen(out));
    CHECK(strncmp(out, "v=0\r\n", 5u) == 0);
    CHECK(strstr(out, "o=- 0 0 IN IP4 192.0.2.1\r\n") != NULL);
    CHECK(strstr(out, "s=front hd\r\n") != NULL);
    CHECK(strstr(out, "c=IN IP4 192.0.2.1\r\n") != NULL);
    CHECK(strstr(out, "a=control:*\r\n") != NULL);
    CHECK(strstr(out, "a=range:npt=0-\r\n") != NULL);
    CHECK(strstr(out, "m=video 0 RTP/AVP 96\r\n") != NULL);
    CHECK(strstr(out, "a=rtpmap:96 H264/90000\r\n") != NULL);
    CHECK(strstr(out, "a=fmtp:96 packetization-mode=1\r\n") != NULL);
    CHECK(strstr(out, "a=control:trackID=0\r\n") != NULL);
    CHECK(strstr(out, "sprop-parameter-sets") == NULL);
    CHECK(strstr(out, "trackID=1") == NULL);
    CHECK(strstr(out, "m=audio") == NULL);
    return 0;
}

static int with_audio_track(void)
{
    v380_sdp_input in;
    char out[V380_SDP_MAX];
    size_t n = 0;
    fill_input(&in, NULL);
    in.audio = true;
    CHECK(v380_sdp_build(&in, out, sizeof(out), &n));
    CHECK(n == strlen(out));
    CHECK(strstr(out, "m=video 0 RTP/AVP 96\r\n") != NULL);
    CHECK(strstr(out, "a=control:trackID=0\r\n") != NULL);
    CHECK(strstr(out, "m=audio 0 RTP/AVP 8\r\n"
                      "a=rtpmap:8 PCMA/8000/1\r\n"
                      "a=ptime:20\r\n"
                      "a=control:trackID=1\r\n") != NULL);
    return 0;
}

static int with_parameter_sets(void)
{
    v380_sdp_input in;
    v380_h264_cache cache;
    char out[V380_SDP_MAX];
    size_t n = 0;
    (void)memset(&cache, 0, sizeof(cache));
    (void)memcpy(cache.sps, sps, sizeof(sps));
    cache.sps_len = sizeof(sps);
    (void)memcpy(cache.pps, pps, sizeof(pps));
    cache.pps_len = sizeof(pps);
    cache.profile_level_id = 0x42c00cu;
    cache.valid = true;
    fill_input(&in, &cache);
    CHECK(v380_sdp_build(&in, out, sizeof(out), &n));
    CHECK(strstr(out, "a=fmtp:96 packetization-mode=1;profile-level-id="
                      "42c00c;sprop-parameter-sets=Z0LADKY=,aMhC\r\n") != NULL);
    return 0;
}

/* A cache that was never completed (or reset) is ignored rather than
 * half-reported: the sets then travel in-band. */
static int invalid_cache_falls_back(void)
{
    v380_sdp_input in;
    v380_h264_cache cache;
    char out[V380_SDP_MAX];
    size_t n = 0;
    (void)memset(&cache, 0, sizeof(cache));
    (void)memcpy(cache.sps, sps, sizeof(sps));
    cache.sps_len = sizeof(sps);
    cache.valid = false; /* no PPS seen yet */
    fill_input(&in, &cache);
    CHECK(v380_sdp_build(&in, out, sizeof(out), &n));
    CHECK(strstr(out, "sprop-parameter-sets") == NULL);
    CHECK(strstr(out, "profile-level-id") == NULL);
    return 0;
}

static int ipv6_origin_and_connection(void)
{
    v380_sdp_input in;
    char out[V380_SDP_MAX];
    size_t n = 0;
    fill_input(&in, NULL);
    in.address = "2001:db8::1";
    in.ipv6 = true;
    CHECK(v380_sdp_build(&in, out, sizeof(out), &n));
    CHECK(strstr(out, "o=- 0 0 IN IP6 2001:db8::1\r\n") != NULL);
    CHECK(strstr(out, "c=IN IP6 2001:db8::1\r\n") != NULL);
    CHECK(strstr(out, "IN IP4") == NULL);
    return 0;
}

static int rejects_bad_parameters(void)
{
    v380_sdp_input in;
    v380_h264_cache cache;
    char out[V380_SDP_MAX];
    size_t n = 0;
    (void)memset(&cache, 0, sizeof(cache));
    fill_input(&in, &cache);
    CHECK(!v380_sdp_build(&in, out, 64u, &n)); /* cannot hold the text */
    CHECK(!v380_sdp_build(&in, out, sizeof(out), NULL));
    CHECK(!v380_sdp_build(NULL, out, sizeof(out), &n));
    in.name = NULL;
    CHECK(!v380_sdp_build(&in, out, sizeof(out), &n));
    fill_input(&in, &cache);
    in.address = NULL;
    CHECK(!v380_sdp_build(&in, out, sizeof(out), &n));
    fill_input(&in, &cache);
    in.quality = (v380_stream_kind)99;
    CHECK(!v380_sdp_build(&in, out, sizeof(out), &n));
    return 0;
}

int main(void)
{
    RUN(without_parameter_sets);
    RUN(with_audio_track);
    RUN(with_parameter_sets);
    RUN(invalid_cache_falls_back);
    RUN(ipv6_origin_and_connection);
    RUN(rejects_bad_parameters);
    return test_report();
}
