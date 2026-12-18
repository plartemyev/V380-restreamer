/* SPDX-License-Identifier: GPL-2.0-only */

/* Frame layer unit tests (PLAN.md sections 8, 10, 17): fragment assembly,
 * sequence and size rejection, resynchronization, the 2 s timeout, the
 * 16-byte media header skip with 64/80-byte decryption, H.264 Annex-B
 * validation, and the SPS/PPS/keyframe cache. All inputs are synthetic. */

#include "test_util.h"
#include "v380/crypto.h"
#include "v380/endian.h"
#include "v380/frame.h"

#include <stdio.h>
#include <string.h>

static size_t put_fragment(uint8_t *out, uint8_t type, uint16_t total,
                           uint16_t current, const uint8_t *payload,
                           uint16_t payload_len)
{
    out[0] = V380_FRAME_MAGIC;
    out[1] = type;
    out[2] = 0u;
    v380_wr_le16(out + 3u, total);
    v380_wr_le16(out + 5u, current);
    v380_wr_le16(out + 7u, payload_len);
    out[9] = 0u;
    out[10] = 0u;
    out[11] = 0u;
    if (payload_len > 0u) {
        (void)memcpy(out + V380_FRAME_HEADER_SIZE, payload, payload_len);
    }
    return (size_t)V380_FRAME_HEADER_SIZE + (size_t)payload_len;
}

static int parser_single_fragment(void)
{
    static uint8_t buf[256];
    uint8_t stream[64];
    const uint8_t payload[5] = {0x11, 0x22, 0x33, 0x44, 0x55};
    v380_frame_parser p;
    v380_frame_parser_init(&p, buf, sizeof(buf));
    size_t n = put_fragment(stream, V380_FRAME_TYPE_I, 1u, 0u, payload,
                            (uint16_t)sizeof(payload));
    v380_frame fr;
    size_t used = 0;
    CHECK(v380_frame_feed(&p, stream, n, 0u, &used, &fr) == V380_FRAME_OK);
    CHECK(used == n);
    CHECK(fr.len == sizeof(payload));
    CHECK(fr.type == V380_FRAME_TYPE_I);
    CHECK(fr.channel == 0u);
    CHECK(fr.fragments == 1u);
    CHECK(memcmp(fr.data, payload, sizeof(payload)) == 0);
    CHECK(p.completed == 1u);
    CHECK(p.malformed == 0u);
    return 0;
}

/* Fragment headers and payloads may be split at any byte by TCP. */
static int parser_byte_batches(void)
{
    static uint8_t buf[1024];
    uint8_t stream[512];
    const uint8_t data[6] = {'a', 'b', 'c', 'd', 'e', 'f'};
    v380_frame_parser p;
    v380_frame_parser_init(&p, buf, sizeof(buf));
    size_t n = put_fragment(stream, V380_FRAME_TYPE_P, 3u, 0u, data, 2u);
    n += put_fragment(stream + n, V380_FRAME_TYPE_P, 3u, 1u, data + 2, 2u);
    n += put_fragment(stream + n, V380_FRAME_TYPE_P, 3u, 2u, data + 4, 2u);
    v380_frame fr;
    bool complete = false;
    for (size_t i = 0; i < n; i++) {
        size_t used = 0;
        v380_frame_err rc =
            v380_frame_feed(&p, stream + i, 1u, (uint64_t)i, &used, &fr);
        CHECK(used == 1u);
        if (rc == V380_FRAME_OK) {
            CHECK(i + 1u == n); /* only the final byte completes the frame */
            complete = true;
        } else {
            CHECK(rc == V380_FRAME_NEED_MORE);
        }
    }
    CHECK(complete);
    CHECK(fr.len == sizeof(data));
    CHECK(memcmp(fr.data, data, sizeof(data)) == 0);
    CHECK(fr.fragments == 3u);
    CHECK(p.completed == 1u);
    CHECK(p.malformed == 0u);
    return 0;
}

/* Two frames in one batch: the first feed stops exactly at the first frame
 * boundary and reports how many bytes it used. */
static int parser_two_frames_one_batch(void)
{
    static uint8_t buf[256];
    uint8_t stream[128];
    const uint8_t one[2] = {0x01, 0x02};
    const uint8_t two[3] = {0x03, 0x04, 0x05};
    v380_frame_parser p;
    v380_frame_parser_init(&p, buf, sizeof(buf));
    size_t n1 = put_fragment(stream, V380_FRAME_TYPE_I, 1u, 0u, one, 2u);
    size_t n2 = put_fragment(stream + n1, V380_FRAME_TYPE_P, 1u, 0u, two, 3u);
    v380_frame fr;
    size_t used = 0;
    CHECK(v380_frame_feed(&p, stream, n1 + n2, 0u, &used, &fr) ==
          V380_FRAME_OK);
    CHECK(used == n1);
    CHECK(fr.len == sizeof(one));
    CHECK(memcmp(fr.data, one, sizeof(one)) == 0);
    used = 0;
    CHECK(v380_frame_feed(&p, stream + n1, n2, 1u, &used, &fr) ==
          V380_FRAME_OK);
    CHECK(used == n2);
    CHECK(fr.len == sizeof(two));
    CHECK(memcmp(fr.data, two, sizeof(two)) == 0);
    CHECK(p.completed == 2u);
    return 0;
}

/* A missing/duplicate fragment drops the partial frame; fragments that
 * cannot belong to the active frame are skipped and the parser recovers on
 * the next frame start. */
static int parser_sequence_mismatch(void)
{
    static uint8_t buf[256];
    uint8_t stream[256];
    const uint8_t a[2] = {0xa1, 0xa2};
    const uint8_t b[2] = {0xb1, 0xb2};
    const uint8_t c[2] = {0xc1, 0xc2};
    const uint8_t good[2] = {0xd1, 0xd2};
    v380_frame_parser p;
    v380_frame_parser_init(&p, buf, sizeof(buf));
    size_t n = put_fragment(stream, V380_FRAME_TYPE_I, 3u, 0u, a, 2u);
    n += put_fragment(stream + n, V380_FRAME_TYPE_I, 3u, 2u, c, 2u);
    n += put_fragment(stream + n, V380_FRAME_TYPE_I, 3u, 1u, b, 2u);
    n += put_fragment(stream + n, V380_FRAME_TYPE_P, 1u, 0u, good, 2u);
    v380_frame fr;
    size_t used = 0;
    CHECK(v380_frame_feed(&p, stream, n, 0u, &used, &fr) == V380_FRAME_OK);
    CHECK(used == n);
    CHECK(fr.len == sizeof(good));
    CHECK(memcmp(fr.data, good, sizeof(good)) == 0);
    CHECK(p.completed == 1u);
    CHECK(p.malformed >= 2u);
    return 0;
}

/* Garbage between frames is skipped once and the next frame is parsed. */
static int parser_resync_garbage(void)
{
    static uint8_t buf[256];
    uint8_t stream[128];
    const uint8_t payload[3] = {0x31, 0x32, 0x33};
    v380_frame_parser p;
    v380_frame_parser_init(&p, buf, sizeof(buf));
    (void)memset(stream, 0x11, 5u); /* no 0x7f in the garbage */
    size_t n =
        5u + put_fragment(stream + 5u, V380_FRAME_TYPE_P, 1u, 0u, payload, 3u);
    v380_frame fr;
    size_t used = 0;
    CHECK(v380_frame_feed(&p, stream, n, 0u, &used, &fr) == V380_FRAME_OK);
    CHECK(fr.len == sizeof(payload));
    CHECK(memcmp(fr.data, payload, sizeof(payload)) == 0);
    CHECK(p.completed == 1u);
    CHECK(p.malformed == 1u);
    return 0;
}

/* Byte-wise resync across 0x1f/0x6f control bytes and a stray 0x7f that sits
 * less than 12 bytes before a real frame header (docs/PROTOCOL.md 7.1): an
 * unparsable 12-byte candidate must not swallow the real 0x7f inside it. */
static int parser_resync_bytewise(void)
{
    static uint8_t buf[256];
    uint8_t stream[128];
    const uint8_t payload[4] = {0x41, 0x42, 0x43, 0x44};
    /* 0x1f, 0x6f control bytes, then a stray 0x7f with total=0 only 5 bytes
     * ahead of the real 0x7f header. */
    static const uint8_t prefix[] = {0x1fu, 0x6fu, 0x7fu, 0x00u,
                                     0x00u, 0x00u, 0x00u};
    (void)memcpy(stream, prefix, sizeof(prefix));
    size_t n = sizeof(prefix) + put_fragment(stream + sizeof(prefix),
                                             V380_FRAME_TYPE_I, 1u, 0u, payload,
                                             (uint16_t)sizeof(payload));

    /* Whole-batch feed. */
    v380_frame_parser p;
    v380_frame_parser_init(&p, buf, sizeof(buf));
    v380_frame fr;
    size_t used = 0;
    CHECK(v380_frame_feed(&p, stream, n, 0u, &used, &fr) == V380_FRAME_OK);
    CHECK(used == n);
    CHECK(fr.len == sizeof(payload));
    CHECK(memcmp(fr.data, payload, sizeof(payload)) == 0);
    CHECK(p.completed == 1u);
    CHECK(p.malformed >= 2u);

    /* Same resync fed one byte at a time with consecutive stray 0x7f bytes
     * whose candidate windows have invalid total=0 before the real header. */
    static const uint8_t prefix2[] = {0x1fu, 0x6fu, 0x7fu, 0x7fu,
                                      0x00u, 0x00u, 0x00u};
    uint8_t stream2[128];
    (void)memcpy(stream2, prefix2, sizeof(prefix2));
    size_t n2 = sizeof(prefix2) + put_fragment(stream2 + sizeof(prefix2),
                                               V380_FRAME_TYPE_P, 1u, 0u,
                                               payload,
                                               (uint16_t)sizeof(payload));
    v380_frame_parser_init(&p, buf, sizeof(buf));
    bool complete = false;
    for (size_t i = 0; i < n2; i++) {
        used = 0;
        v380_frame_err rc =
            v380_frame_feed(&p, stream2 + i, 1u, (uint64_t)i, &used, &fr);
        CHECK(used == 1u);
        if (rc == V380_FRAME_OK) {
            CHECK(i + 1u == n2);
            complete = true;
        } else {
            CHECK(rc == V380_FRAME_NEED_MORE);
        }
    }
    CHECK(complete);
    CHECK(fr.len == sizeof(payload));
    CHECK(memcmp(fr.data, payload, sizeof(payload)) == 0);
    CHECK(p.completed == 1u);
    return 0;
}

/* total outside 1..4096 and current >= total are rejected. */
static int parser_rejects_bad_fields(void)
{
    static uint8_t buf[256];
    uint8_t stream[128];
    const uint8_t payload[1] = {0x77};
    v380_frame_parser p;
    v380_frame_parser_init(&p, buf, sizeof(buf));
    size_t n = put_fragment(stream, V380_FRAME_TYPE_I, 0u, 0u, payload, 1u);
    n += put_fragment(stream + n, V380_FRAME_TYPE_I, 1u, 1u, payload, 1u);
    n += put_fragment(stream + n, V380_FRAME_TYPE_I, 4097u, 0u, payload, 1u);
    n += put_fragment(stream + n, V380_FRAME_TYPE_I, 1u, 0u, payload, 1u);
    v380_frame fr;
    size_t used = 0;
    CHECK(v380_frame_feed(&p, stream, n, 0u, &used, &fr) == V380_FRAME_OK);
    CHECK(fr.len == 1u);
    CHECK(fr.data[0] == 0x77);
    CHECK(p.completed == 1u);
    /* Each rejected header is counted, and the payload bytes that follow it
     * are indistinguishable from garbage until the next 0x7f. */
    CHECK(p.malformed >= 3u);
    return 0;
}

/* Frames larger than the assembly buffer are dropped, not truncated, and
 * the parser resynchronizes on the next frame. */
static int parser_rejects_oversize(void)
{
    static uint8_t buf[32];
    uint8_t stream[128];
    uint8_t big[20];
    const uint8_t small[4] = {0x01, 0x02, 0x03, 0x04};
    (void)memset(big, 0x5a, sizeof(big));
    v380_frame_parser p;
    v380_frame_parser_init(&p, buf, sizeof(buf));
    size_t n = put_fragment(stream, V380_FRAME_TYPE_I, 2u, 0u, big, 20u);
    n += put_fragment(stream + n, V380_FRAME_TYPE_I, 2u, 1u, big, 20u);
    v380_frame fr;
    size_t used = 0;
    CHECK(v380_frame_feed(&p, stream, n, 0u, &used, &fr) ==
          V380_FRAME_NEED_MORE);
    CHECK(p.completed == 0u);
    CHECK(p.oversize == 1u);
    n = put_fragment(stream, V380_FRAME_TYPE_P, 1u, 0u, small, 4u);
    used = 0;
    CHECK(v380_frame_feed(&p, stream, n, 1u, &used, &fr) == V380_FRAME_OK);
    CHECK(fr.len == sizeof(small));
    CHECK(memcmp(fr.data, small, sizeof(small)) == 0);
    CHECK(p.completed == 1u);
    return 0;
}

/* A fragment header split across reads is staged in the parser. */
static int parser_split_header(void)
{
    static uint8_t buf[128];
    uint8_t stream[64];
    const uint8_t payload[4] = {'w', 'x', 'y', 'z'};
    v380_frame_parser p;
    v380_frame_parser_init(&p, buf, sizeof(buf));
    size_t n = put_fragment(stream, V380_FRAME_TYPE_I, 1u, 0u, payload, 4u);
    v380_frame fr;
    size_t used = 0;
    CHECK(v380_frame_feed(&p, stream, 5u, 0u, &used, &fr) ==
          V380_FRAME_NEED_MORE);
    CHECK(used == 5u);
    used = 0;
    CHECK(v380_frame_feed(&p, stream + 5u, n - 5u, 1u, &used, &fr) ==
          V380_FRAME_OK);
    CHECK(used == n - 5u);
    CHECK(fr.len == sizeof(payload));
    CHECK(memcmp(fr.data, payload, sizeof(payload)) == 0);
    return 0;
}

/* The final fragment may carry no payload; the frame completes on its
 * header. */
static int parser_zero_payload_final(void)
{
    static uint8_t buf[128];
    uint8_t stream[64];
    const uint8_t payload[3] = {0x0a, 0x0b, 0x0c};
    v380_frame_parser p;
    v380_frame_parser_init(&p, buf, sizeof(buf));
    size_t n = put_fragment(stream, V380_FRAME_TYPE_I, 2u, 0u, payload, 3u);
    n += put_fragment(stream + n, V380_FRAME_TYPE_I, 2u, 1u, NULL, 0u);
    v380_frame fr;
    size_t used = 0;
    CHECK(v380_frame_feed(&p, stream, n, 0u, &used, &fr) == V380_FRAME_OK);
    CHECK(used == n);
    CHECK(fr.len == sizeof(payload));
    CHECK(memcmp(fr.data, payload, sizeof(payload)) == 0);
    CHECK(fr.fragments == 2u);
    return 0;
}

/* A zero-length intermediate fragment advances the sequence without adding
 * bytes. */
static int parser_zero_payload_first(void)
{
    static uint8_t buf[128];
    uint8_t stream[64];
    const uint8_t payload[3] = {0x0d, 0x0e, 0x0f};
    v380_frame_parser p;
    v380_frame_parser_init(&p, buf, sizeof(buf));
    size_t n = put_fragment(stream, V380_FRAME_TYPE_P, 2u, 0u, NULL, 0u);
    n += put_fragment(stream + n, V380_FRAME_TYPE_P, 2u, 1u, payload, 3u);
    v380_frame fr;
    size_t used = 0;
    CHECK(v380_frame_feed(&p, stream, n, 0u, &used, &fr) == V380_FRAME_OK);
    CHECK(used == n);
    CHECK(fr.len == sizeof(payload));
    CHECK(memcmp(fr.data, payload, sizeof(payload)) == 0);
    CHECK(fr.fragments == 2u);
    return 0;
}

/* An incomplete frame is dropped after two seconds (PROTOCOL.md 11). */
static int parser_times_out(void)
{
    static uint8_t buf[128];
    uint8_t stream[128];
    const uint8_t first[2] = {0x01, 0x02};
    const uint8_t second[2] = {0x03, 0x04};
    const uint8_t fresh[3] = {0x05, 0x06, 0x07};
    v380_frame_parser p;
    v380_frame_parser_init(&p, buf, sizeof(buf));
    size_t n = put_fragment(stream, V380_FRAME_TYPE_I, 2u, 0u, first, 2u);
    v380_frame fr;
    size_t used = 0;
    CHECK(v380_frame_feed(&p, stream, n, 0u, &used, &fr) ==
          V380_FRAME_NEED_MORE);
    n = put_fragment(stream, V380_FRAME_TYPE_I, 2u, 1u, second, 2u);
    used = 0;
    CHECK(v380_frame_feed(&p, stream, n, (uint64_t)V380_FRAME_TIMEOUT_MS + 1u,
                          &used, &fr) == V380_FRAME_NEED_MORE);
    CHECK(p.timed_out == 1u);
    CHECK(p.completed == 0u);
    n = put_fragment(stream, V380_FRAME_TYPE_P, 1u, 0u, fresh, 3u);
    used = 0;
    CHECK(v380_frame_feed(&p, stream, n, (uint64_t)V380_FRAME_TIMEOUT_MS + 2u,
                          &used, &fr) == V380_FRAME_OK);
    CHECK(fr.len == sizeof(fresh));
    CHECK(memcmp(fr.data, fresh, sizeof(fresh)) == 0);
    CHECK(p.completed == 1u);
    return 0;
}

static int parser_bad_params(void)
{
    static uint8_t buf[64];
    uint8_t byte = 0u;
    v380_frame_parser p;
    v380_frame fr;
    size_t used = 0;
    v380_frame_parser_init(&p, buf, sizeof(buf));
    CHECK(v380_frame_feed(NULL, &byte, 1u, 0u, &used, &fr) ==
          V380_FRAME_E_PARAM);
    CHECK(v380_frame_feed(&p, NULL, 1u, 0u, &used, &fr) == V380_FRAME_E_PARAM);
    CHECK(v380_frame_feed(&p, &byte, 1u, 0u, NULL, &fr) == V380_FRAME_E_PARAM);
    CHECK(v380_frame_feed(&p, &byte, 1u, 0u, &used, NULL) ==
          V380_FRAME_E_PARAM);
    CHECK(v380_frame_feed(&p, &byte, (size_t)V380_FRAME_FEED_MAX + 1u, 0u,
                          &used, &fr) == V380_FRAME_E_PARAM);
    v380_frame_parser_init(NULL, buf, sizeof(buf)); /* tolerated */
    v380_frame_parser_reset(NULL);                  /* tolerated */
    return 0;
}

/* Builds an 80-byte encrypted group: 64 plaintext bytes encrypted with the
 * media key, then 16 bytes that stay in the clear. */
static int put_media_group(uint8_t *out, const uint8_t key[16],
                           const uint8_t plain[64])
{
    uint8_t enc[64];
    if (v380_crypto_aes128_ecb_encrypt(key, plain, 64u, enc) !=
        V380_CRYPTO_OK) {
        return 1;
    }
    (void)memcpy(out, enc, sizeof(enc));
    (void)memset(out + 64, 0xee, 16u);
    return 0;
}

static int decrypt_skips_media_header(void)
{
    uint8_t key[16];
    uint8_t frame[16u + 80u + 10u];
    uint8_t plain[64];
    uint8_t expect[sizeof(frame)];
    CHECK(v380_crypto_media_key(0x01020304u, key) == V380_CRYPTO_OK);
    (void)memset(frame, 0xaa, 16u); /* media header: never decrypted */
    for (size_t i = 0; i < sizeof(plain); i++) {
        plain[i] = (uint8_t)(i * 3u + 1u);
    }
    CHECK(put_media_group(frame + 16u, key, plain) == 0);
    (void)memcpy(frame + 16u + 80u, "tail-bytes", 10u);
    (void)memcpy(expect, frame, sizeof(frame));
    (void)memcpy(expect + 16u, plain, sizeof(plain));
    v380_crypto_ecb *ecb = v380_crypto_ecb_new();
    CHECK(ecb != NULL);
    CHECK(v380_frame_decrypt(ecb, frame, sizeof(frame)) == V380_FRAME_E_CRYPTO);
    CHECK(v380_crypto_ecb_set_key(ecb, key) == V380_CRYPTO_OK);
    CHECK(v380_frame_decrypt(ecb, frame, sizeof(frame)) == V380_FRAME_OK);
    CHECK(memcmp(frame, expect, sizeof(frame)) == 0);
    CHECK(v380_frame_decrypt(ecb, frame, 16u) == V380_FRAME_E_MALFORMED);
    CHECK(v380_frame_decrypt(NULL, frame, sizeof(frame)) == V380_FRAME_E_PARAM);
    v380_crypto_ecb_free(ecb);
    return 0;
}

static const uint8_t test_sps[] = {0x67, 0x42, 0x00, 0x1e, 0x95, 0xa8, 0x28};
static const uint8_t test_pps[] = {0x68, 0xce, 0x3c, 0x80};
static const uint8_t test_idr[] = {0x65, 0x88, 0x84, 0x21, 0x7f, 0x33};
static const uint8_t test_p[] = {0x41, 0x9a, 0x22, 0x07};

static size_t put_sc(uint8_t *out, bool four)
{
    if (four) {
        out[0] = 0u;
        out[1] = 0u;
        out[2] = 0u;
        out[3] = 1u;
        return 4u;
    }
    out[0] = 0u;
    out[1] = 0u;
    out[2] = 1u;
    return 3u;
}

static size_t build_annexb(uint8_t *out, size_t cap)
{
    size_t n = 0u;
    size_t need = 4u + sizeof(test_sps) + 3u + sizeof(test_pps) + 3u +
                  sizeof(test_idr) + 3u + sizeof(test_p);
    if (cap < need) {
        return 0u;
    }
    n += put_sc(out + n, true);
    (void)memcpy(out + n, test_sps, sizeof(test_sps));
    n += sizeof(test_sps);
    n += put_sc(out + n, false);
    (void)memcpy(out + n, test_pps, sizeof(test_pps));
    n += sizeof(test_pps);
    n += put_sc(out + n, false);
    (void)memcpy(out + n, test_idr, sizeof(test_idr));
    n += sizeof(test_idr);
    n += put_sc(out + n, false);
    (void)memcpy(out + n, test_p, sizeof(test_p));
    n += sizeof(test_p);
    return n;
}

static int h264_parse_valid(void)
{
    uint8_t buf[128];
    size_t n = build_annexb(buf, sizeof(buf));
    CHECK(n > 0u);
    v380_h264_info info;
    CHECK(v380_frame_h264_parse(buf, n, &info) == V380_FRAME_OK);
    CHECK(info.nal_count == 4u);
    CHECK(info.idr_count == 1u);
    CHECK(info.has_sps && info.has_pps && info.has_idr);
    CHECK(info.sps_len == sizeof(test_sps));
    CHECK(memcmp(info.sps, test_sps, sizeof(test_sps)) == 0);
    CHECK(info.pps_len == sizeof(test_pps));
    CHECK(memcmp(info.pps, test_pps, sizeof(test_pps)) == 0);
    return 0;
}

static int h264_parse_rejects(void)
{
    static const uint8_t garbage[] = {'n', 'o', 'p', 'e'};
    static const uint8_t sc_only[] = {0x00, 0x00, 0x01};
    static const uint8_t empty_nal[] = {0x00,  0x00,  0x01u, 0x00u,
                                        0x00u, 0x01u, 0x41u};
    static const uint8_t forbidden[] = {0x00, 0x00, 0x01u, 0x80u};
    static const uint8_t type_zero[] = {0x00, 0x00, 0x01u, 0x00u, 0x11u};
    v380_h264_info info;
    CHECK(v380_frame_h264_parse(garbage, 0u, &info) == V380_FRAME_E_MALFORMED);
    CHECK(v380_frame_h264_parse(garbage, sizeof(garbage), &info) ==
          V380_FRAME_E_MALFORMED);
    CHECK(v380_frame_h264_parse(sc_only, sizeof(sc_only), &info) ==
          V380_FRAME_E_MALFORMED);
    CHECK(v380_frame_h264_parse(empty_nal, sizeof(empty_nal), &info) ==
          V380_FRAME_E_MALFORMED);
    CHECK(v380_frame_h264_parse(forbidden, sizeof(forbidden), &info) ==
          V380_FRAME_E_MALFORMED);
    CHECK(v380_frame_h264_parse(type_zero, sizeof(type_zero), &info) ==
          V380_FRAME_E_MALFORMED);
    CHECK(v380_frame_h264_parse(NULL, 4u, &info) == V380_FRAME_E_PARAM);
    CHECK(v380_frame_h264_parse(garbage, sizeof(garbage), NULL) ==
          V380_FRAME_E_PARAM);
    return 0;
}

/* More NAL units than the parser cap is malformed camera input, not an
 * assertion failure: the cap is enforced without V380_ASSERT. */
static int h264_parse_nal_cap(void)
{
    static uint8_t buf[(V380_H264_MAX_NALS + 1u) * 4u];
    size_t n = 0u;
    for (uint32_t i = 0u; i <= V380_H264_MAX_NALS; i++) {
        n += put_sc(buf + n, false);
        buf[n++] = 0x09u; /* access unit delimiter */
    }
    v380_h264_info info;
    CHECK(v380_frame_h264_parse(buf, n - 4u, &info) == V380_FRAME_OK);
    CHECK(info.nal_count == V380_H264_MAX_NALS);
    CHECK(v380_frame_h264_parse(buf, n, &info) == V380_FRAME_E_MALFORMED);
    return 0;
}

/* H.265 parameter-set headers are recognized so the camera module can log
 * the codec as unsupported instead of a generic H.264 failure. */
static int h265_detection(void)
{
    static const uint8_t vps[] = {0x00, 0x00, 0x01u, 0x40u, 0x01u, 0xaau};
    static const uint8_t sps[] = {0x00, 0x00, 0x01u, 0x42u, 0x01u, 0xbbu};
    static const uint8_t pps[] = {0x00, 0x00, 0x01u, 0x44u, 0x01u, 0xccu};
    static const uint8_t layer1[] = {0x00, 0x00, 0x01u, 0x41u, 0x01u, 0x00u};
    uint8_t params[sizeof(sps) + sizeof(pps)];
    uint8_t h264[128];
    v380_h264_info info;
    (void)memcpy(params, sps, sizeof(sps));
    (void)memcpy(params + sizeof(sps), pps, sizeof(pps));
    CHECK(v380_frame_looks_h265(vps, sizeof(vps)));
    CHECK(v380_frame_looks_h265(params, sizeof(params)));
    CHECK(!v380_frame_looks_h265(sps, sizeof(sps)));
    CHECK(!v380_frame_looks_h265(layer1, sizeof(layer1)));
    CHECK(!v380_frame_looks_h265(NULL, 0u));
    size_t n = build_annexb(h264, sizeof(h264));
    CHECK(n > 0u);
    CHECK(!v380_frame_looks_h265(h264, n));
    /* A VPS is invalid H.264 (NAL type 0), so the validator rejects it
     * while the detector identifies the codec. */
    CHECK(v380_frame_h264_parse(vps, sizeof(vps), &info) ==
          V380_FRAME_E_MALFORMED);
    return 0;
}

/* The cache becomes valid only once both parameter sets were seen, keeps
 * the SPS profile bytes, and tracks the last IDR access unit. */
static int h264_cache_update(void)
{
    uint8_t buf[128];
    size_t n = build_annexb(buf, sizeof(buf));
    CHECK(n > 0u);
    v380_h264_info info;
    v380_h264_cache cache;
    (void)memset(&cache, 0, sizeof(cache));
    CHECK(v380_frame_h264_parse(buf, n, &info) == V380_FRAME_OK);
    v380_h264_cache_update(&cache, &info, n, 42u);
    CHECK(cache.valid);
    CHECK(cache.sps_len == sizeof(test_sps));
    CHECK(cache.pps_len == sizeof(test_pps));
    CHECK(cache.profile_level_id == 0x42001eu);
    CHECK(cache.keyframes == 1u);
    CHECK(cache.last_keyframe_ms == 42u);
    CHECK(cache.last_keyframe_bytes == n);
    CHECK(memcmp(cache.sps, test_sps, sizeof(test_sps)) == 0);
    CHECK(memcmp(cache.pps, test_pps, sizeof(test_pps)) == 0);
    return 0;
}

/* An SPS larger than the cache is left out instead of truncating the
 * parameter set. */
static int h264_cache_rejects_oversize_sps(void)
{
    uint8_t buf[256];
    size_t n = put_sc(buf, true);
    buf[n] = 0x67u;
    (void)memset(buf + n + 1u, 0x55, (size_t)V380_H264_SPS_MAX);
    n += 1u + (size_t)V380_H264_SPS_MAX;
    v380_h264_info info;
    v380_h264_cache cache;
    (void)memset(&cache, 0, sizeof(cache));
    CHECK(v380_frame_h264_parse(buf, n, &info) == V380_FRAME_OK);
    v380_h264_cache_update(&cache, &info, n, 1u);
    CHECK(!cache.valid);
    CHECK(cache.sps_len == 0u);
    return 0;
}

/* Media header layout (docs/PROTOCOL.md section 7) and outer frame-type
 * classification (section 7 / 8). */
static int media_header_and_kinds(void)
{
    uint8_t raw[V380_FRAME_MEDIA_HEADER_SIZE];
    v380_media_header h;
    const uint64_t ts = UINT64_C(0x0000018f22334455);
    v380_wr_le32(raw + 0u, 0x01020304u);
    v380_wr_le16(raw + 4u, V380_FRAME_TYPE_AUDIO);
    v380_wr_le16(raw + 6u, 8000u);
    v380_wr_le32(raw + 8u, (uint32_t)(ts & 0xffffffffu));
    v380_wr_le32(raw + 12u, (uint32_t)(ts >> 32u));
    CHECK(v380_frame_media_header(raw, sizeof(raw), &h) == V380_FRAME_OK);
    CHECK(h.frame_id == 0x01020304u);
    CHECK(h.media_type == V380_FRAME_TYPE_AUDIO);
    CHECK(h.rate_hint == 8000u);
    CHECK(h.timestamp_ms == ts);
    CHECK(v380_frame_media_header(raw, sizeof(raw) - 1u, &h) ==
          V380_FRAME_E_MALFORMED);
    CHECK(v380_frame_media_header(NULL, sizeof(raw), &h) == V380_FRAME_E_PARAM);
    CHECK(v380_frame_media_header(raw, sizeof(raw), NULL) ==
          V380_FRAME_E_PARAM);

    CHECK(v380_frame_kind_of(V380_FRAME_TYPE_I) == V380_FRAME_KIND_VIDEO);
    CHECK(v380_frame_kind_of(V380_FRAME_TYPE_P) == V380_FRAME_KIND_VIDEO);
    CHECK(v380_frame_kind_of(V380_FRAME_TYPE_AUDIO) == V380_FRAME_KIND_AUDIO);
    CHECK(v380_frame_kind_of(V380_FRAME_TYPE_AUDIO_LEGACY) ==
          V380_FRAME_KIND_AUDIO_LEGACY);
    CHECK(v380_frame_kind_of(0x18u) == V380_FRAME_KIND_VIDEO_OTHER);
    CHECK(v380_frame_kind_of(0x28u) == V380_FRAME_KIND_VIDEO_OTHER);
    CHECK(v380_frame_kind_of(0x29u) == V380_FRAME_KIND_VIDEO_OTHER);
    CHECK(v380_frame_kind_of(0x5cu) == V380_FRAME_KIND_VIDEO_OTHER);
    CHECK(v380_frame_kind_of(0x5bu) == V380_FRAME_KIND_CONTROL);
    CHECK(v380_frame_kind_of(0xfeu) == V380_FRAME_KIND_CONTROL);
    return 0;
}

int main(void)
{
    RUN(parser_single_fragment);
    RUN(parser_byte_batches);
    RUN(parser_two_frames_one_batch);
    RUN(parser_sequence_mismatch);
    RUN(parser_resync_garbage);
    RUN(parser_resync_bytewise);
    RUN(parser_rejects_bad_fields);
    RUN(parser_rejects_oversize);
    RUN(parser_split_header);
    RUN(parser_zero_payload_final);
    RUN(parser_zero_payload_first);
    RUN(parser_times_out);
    RUN(parser_bad_params);
    RUN(decrypt_skips_media_header);
    RUN(h264_parse_valid);
    RUN(h264_parse_rejects);
    RUN(h264_parse_nal_cap);
    RUN(h265_detection);
    RUN(h264_cache_update);
    RUN(h264_cache_rejects_oversize_sps);
    RUN(media_header_and_kinds);
    return test_report();
}
