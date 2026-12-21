/* SPDX-License-Identifier: GPL-2.0-only */

/* RTP unit tests : H.264 packetization
 * (single NAL unit packets, FU-A boundaries, marker bit, sequence and
 * timestamp wrap), the wire-size estimate, the RTCP sender report and
 * BYE, and the capture-clock timeline of a stream. All inputs are
 * synthetic. */

#include "test_util.h"
#include "v380/rtp.h"

#include <string.h>

static uint8_t g_out[65536];

static const uint8_t sps[] = {0x67, 0x42, 0xc0, 0x0c, 0xa6};
static const uint8_t pps[] = {0x68, 0xc8, 0x42};
static const uint8_t idr[] = {0x65, 0x88, 0x84, 0x21, 0x7f, 0x33};
static const uint8_t non_idr[] = {0x41, 0x9a, 0x22, 0x07};

/* One parsed interleaved frame. */
typedef struct {
    uint8_t channel;
    bool marker;
    uint16_t seq;
    uint32_t ts;
    uint32_t ssrc;
    const uint8_t *payload; /* RTP payload, after the 12-byte header */
    size_t len;
} pkt;

static uint32_t be32(const uint8_t *p)
{
    return ((uint32_t)p[0] << 24u) | ((uint32_t)p[1] << 16u) |
           ((uint32_t)p[2] << 8u) | (uint32_t)p[3];
}

static uint16_t be16(const uint8_t *p)
{
    return (uint16_t)(((uint32_t)p[0] << 8u) | (uint32_t)p[1]);
}

static size_t put_nal(uint8_t *out, bool four, const uint8_t *nal, size_t n)
{
    size_t sc = four ? 4u : 3u;
    (void)memset(out, 0, sc);
    out[sc - 1u] = 1u;
    (void)memcpy(out + sc, nal, n);
    return sc + n;
}

/* Parses the frame at *off and advances past it. */
static void get_pkt(size_t *off, pkt *p)
{
    const uint8_t *f = g_out + *off;
    size_t len = (size_t)v380_rtp_frame_len(f);
    CHECKV(f[0] == V380_RTP_MAGIC);
    CHECKV(len >= V380_RTP_HEADER_LEN);
    CHECKV((f[4] >> 6) == 2u);    /* version 2 */
    CHECKV((f[4] & 0x0fu) == 0u); /* no padding, extension, or CSRC */
    CHECKV((f[5] & 0x7fu) == V380_RTP_PT_H264);
    p->channel = v380_rtp_frame_channel(f);
    p->marker = (f[5] & 0x80u) != 0u;
    p->seq = be16(f + 6);
    p->ts = be32(f + 8);
    p->ssrc = be32(f + 12);
    p->payload = f + V380_RTP_INTERLEAVED_HEADER + V380_RTP_HEADER_LEN;
    p->len = len - V380_RTP_HEADER_LEN;
    *off += V380_RTP_INTERLEAVED_HEADER + len;
}

/* Emits every packet of au into g_out; returns the wire size, or 0 when
 * the packetizer stops for any other reason than completion. */
static size_t emit_all(const uint8_t *au, size_t len, v380_rtp_stream *s,
                       size_t *packets)
{
    v380_rtp_buf b = {g_out, sizeof(g_out), 0};
    v380_rtp_enc enc;
    v380_rtp_enc_init(&enc, au, len);
    *packets = 0;
    for (size_t guard = 0; guard < sizeof(g_out); guard++) {
        v380_rtp_step st = v380_rtp_next(&enc, &b, s);
        if (st == V380_RTP_STEP_DONE) {
            return b.len;
        }
        if (st != V380_RTP_STEP_PACKET) {
            return 0;
        }
        (*packets)++;
    }
    return 0;
}

static int ts_from_monotonic_us(void)
{
    CHECK(v380_rtp_ts_from_us(0u) == 0u);
    CHECK(v380_rtp_ts_from_us(1000000u) == 90000u); /* one second */
    CHECK(v380_rtp_ts_from_us(33367u) == 3003u);    /* 33367 * 9 / 100 */
    /* 47721858900 us is 2^32 + 5 clock ticks: wraps modulo 2^32. */
    CHECK(v380_rtp_ts_from_us(UINT64_C(47721858900)) == 5u);
    return 0;
}

/* Four small NAL units become four single NAL unit packets; only the
 * last one carries the marker. */
static int single_nal_packets(void)
{
    static uint8_t au[256];
    static const uint8_t *const nals[] = {sps, pps, idr, non_idr};
    static const size_t lens[] = {sizeof(sps), sizeof(pps), sizeof(idr),
                                  sizeof(non_idr)};
    size_t n = put_nal(au, true, sps, sizeof(sps));
    n += put_nal(au + n, false, pps, sizeof(pps));
    n += put_nal(au + n, false, idr, sizeof(idr));
    n += put_nal(au + n, false, non_idr, sizeof(non_idr));
    v380_rtp_stream s = {0x11223344u, 65534u, 7u, 5u};
    size_t packets = 0;
    size_t wire = emit_all(au, n, &s, &packets);
    size_t need = 0;
    CHECK(wire > 0u);
    CHECK(packets == 4u);
    CHECK(s.seq == 65538u); /* a free-running counter; the wire saw the wrap */
    CHECK(v380_rtp_au_bytes(au, n, &need));
    CHECK(need == wire);
    CHECK(wire == (4u * 16u) + (n - 13u)); /* start codes are not sent */
    size_t off = 0;
    for (size_t i = 0; i < 4u; i++) {
        pkt p;
        get_pkt(&off, &p);
        CHECK(p.channel == 5u);
        CHECK(p.ts == 7u);
        CHECK(p.ssrc == 0x11223344u);
        CHECK(p.seq ==
              v380_rtp_seq16(65534u + (uint32_t)i)); /* 65534, 65535, 0, 1 */
        CHECK(p.marker == (i == 3u));
        CHECK((p.len == lens[i]) && (memcmp(p.payload, nals[i], lens[i]) == 0));
    }
    CHECK(off == wire);
    return 0;
}

/* A 3000-byte NAL unit is sent as three FU-A fragments: the first has
 * S, the last has E and the marker, and the payloads rebuild the unit
 * without its first byte (RFC 6184 section 5.8). */
static int fu_a_fragments(void)
{
    static uint8_t au[4096];
    static uint8_t big[3000];
    big[0] = 0x65; /* F=0, nal_ref_idc=3, type 5 */
    (void)memset(big + 1, 0x55, sizeof(big) - 1u);
    size_t n = put_nal(au, true, big, sizeof(big));
    v380_rtp_stream s = {1u, 100u, 9u, 2u};
    size_t packets = 0;
    size_t wire = emit_all(au, n, &s, &packets);
    size_t need = 0;
    CHECK((packets == 3u) && (s.seq == 103u));
    CHECK(v380_rtp_au_bytes(au, n, &need));
    CHECK(need == wire);
    static const size_t lens[] = {1386u, 1386u, 227u};
    static const uint8_t heads[] = {0x85u, 0x05u, 0x45u};
    size_t off = 0;
    size_t rebuilt = 0;
    static uint8_t joined[3000];
    for (size_t i = 0; i < 3u; i++) {
        pkt p;
        get_pkt(&off, &p);
        CHECK(p.channel == 2u);
        CHECK(p.seq == (uint16_t)(100u + i));
        CHECK(p.ts == 9u);
        CHECK(p.ssrc == 1u);
        CHECK(p.marker == (i == 2u));
        CHECK(p.len == lens[i] + 2u);
        CHECK(p.payload[0] == 0x7cu); /* F and nal_ref_idc kept, type 28 */
        CHECK(p.payload[1] == heads[i]);
        (void)memcpy(joined + 1u + rebuilt, p.payload + 2, lens[i]);
        rebuilt += lens[i];
    }
    joined[0] = big[0];
    CHECK((rebuilt == sizeof(big) - 1u) &&
          (memcmp(joined, big, sizeof(big)) == 0));
    return 0;
}

/* A NAL unit of at most 1388 bytes is one packet; one byte more needs
 * FU-A, and every size estimate matches what is emitted. */
static int fu_boundaries(void)
{
    static const size_t sizes[] = {1u, 1388u, 1389u, 2773u, 2774u};
    static const size_t expected[] = {1u, 1u, 2u, 2u, 3u};
    static uint8_t au[4096];
    for (size_t i = 0; i < (sizeof(sizes) / sizeof(sizes[0])); i++) {
        au[0] = 0;
        au[1] = 0;
        au[2] = 1;
        au[3] = 0x41;
        (void)memset(au + 4, 0x55, sizes[i] - 1u);
        v380_rtp_stream s = {1u, 0u, 0u, 0u};
        size_t packets = 0;
        size_t need = 0;
        size_t wire = emit_all(au, sizes[i] + 3u, &s, &packets);
        CHECK(packets == expected[i]);
        CHECK(v380_rtp_au_bytes(au, sizes[i] + 3u, &need));
        CHECK(need == wire);
        /* Single packets carry the NAL unit whole. */
        if (expected[i] == 1u) {
            pkt p;
            size_t off = 0;
            get_pkt(&off, &p);
            CHECK((p.len == sizes[i]) && p.marker);
        }
    }
    return 0;
}

/* Four-byte start codes and trailing zero bytes are not part of a NAL
 * unit and are never sent. */
static int start_codes_and_trailing_zeros(void)
{
    static const uint8_t au[] = {0x00, 0x00, 0x00, 0x01, 0x67, 0x42,
                                 0x00, 0x1e, 0x00, 0x00, 0x00, 0x01,
                                 0x65, 0x88, 0x00, 0x00};
    static const uint8_t first[] = {0x67, 0x42, 0x00, 0x1e};
    static const uint8_t second[] = {0x65, 0x88};
    v380_rtp_stream s = {1u, 0u, 0u, 0u};
    size_t packets = 0;
    size_t wire = emit_all(au, sizeof(au), &s, &packets);
    size_t need = 0;
    pkt p;
    size_t off = 0;
    CHECK(packets == 2u);
    CHECK(v380_rtp_au_bytes(au, sizeof(au), &need));
    CHECK(need == wire);
    get_pkt(&off, &p);
    CHECK((p.len == sizeof(first)) && !p.marker &&
          (memcmp(p.payload, first, sizeof(first)) == 0));
    get_pkt(&off, &p);
    CHECK((p.len == sizeof(second)) && p.marker &&
          (memcmp(p.payload, second, sizeof(second)) == 0));
    /* Consecutive start codes form an empty NAL unit: the packetizer skips
     * it and the wire-size estimate must agree instead of asserting. */
    static const uint8_t gap[] = {0x00, 0x00, 0x01, 0x00, 0x00, 0x01,
                                  0x65, 0x88};
    static const uint8_t only[] = {0x65, 0x88};
    size_t gap_packets = 0;
    size_t gap_wire = emit_all(gap, sizeof(gap), &s, &gap_packets);
    CHECK((gap_packets == 1u) && (gap_wire > 0u));
    CHECK(v380_rtp_au_bytes(gap, sizeof(gap), &need));
    CHECK(need == gap_wire);
    off = 0;
    get_pkt(&off, &p);
    CHECK((p.len == sizeof(only)) &&
          (memcmp(p.payload, only, sizeof(only)) == 0));
    return 0;
}

static int rejects_other_input(void)
{
    static const uint8_t junk[] = {'g', 'a', 'r', 'b', 'a', 'g', 'e', '!'};
    static const uint8_t au[] = {0x00, 0x00, 0x01, 0x67, 0x42};
    uint8_t scratch[8];
    v380_rtp_stream s = {1u, 0u, 0u, 0u};
    v380_rtp_enc enc;
    v380_rtp_buf big = {g_out, sizeof(g_out), 0};
    v380_rtp_buf tiny = {scratch, sizeof(scratch), 0};
    size_t packets = 0;
    size_t need = 0;
    /* Not Annex-B: refused without any output. */
    CHECK(emit_all(junk, sizeof(junk), &s, &packets) == 0u);
    v380_rtp_enc_init(&enc, junk, sizeof(junk));
    CHECK(v380_rtp_next(&enc, &big, &s) == V380_RTP_STEP_BAD);
    CHECK((big.len == 0u) && (s.seq == 0u));
    CHECK(!v380_rtp_au_bytes(junk, sizeof(junk), &need));
    /* An empty access unit is complete without packets. */
    v380_rtp_enc_init(&enc, NULL, 0u);
    CHECK(v380_rtp_next(&enc, &big, &s) == V380_RTP_STEP_DONE);
    /* A valid unit with no room for a packet: nothing is written. */
    v380_rtp_enc_init(&enc, au, sizeof(au));
    CHECK(v380_rtp_next(&enc, &tiny, &s) == V380_RTP_STEP_BAD);
    CHECK(tiny.len == 0u);
    CHECK(!v380_rtp_put_single(&tiny, &s, sps, sizeof(sps), false));
    CHECK(!v380_rtp_put_single(&tiny, &s, NULL, 1u, false));
    CHECK(!v380_rtp_put_single(&tiny, &s, sps, 0u, false));
    CHECK(s.seq == 0u);
    return 0;
}

static int rtcp_packets(void)
{
    v380_rtp_buf b = {g_out, sizeof(g_out), 0};
    v380_rtp_buf tiny;
    uint8_t scratch[8];
    const uint8_t *p;
    const uint8_t *bye;
    /* Unix time 1.5 s is NTP 2208988801.5. */
    CHECK(v380_rtp_rtcp_sr(&b, 0xdeadbeefu, 1u, 1500u, 77u, 5u, 1000u));
    CHECK(b.len == V380_RTP_INTERLEAVED_HEADER + 28u);
    CHECK((g_out[0] == V380_RTP_MAGIC) &&
          (v380_rtp_frame_channel(g_out) == 1u));
    CHECK(v380_rtp_frame_len(g_out) == 28u);
    p = g_out + V380_RTP_INTERLEAVED_HEADER;
    CHECK((p[0] == 0x80u) && (p[1] == V380_RTCP_PT_SR));
    CHECK(be16(p + 2) == 6u); /* six words follow the first eight bytes */
    CHECK(be32(p + 4) == 0xdeadbeefu);
    CHECK(be32(p + 8) == 2208988801u);
    CHECK(be32(p + 12) == 0x80000000u);
    CHECK((be32(p + 16) == 77u) && (be32(p + 20) == 5u) &&
          (be32(p + 24) == 1000u));
    CHECK(v380_rtp_rtcp_bye(&b, 0xdeadbeefu, 1u));
    CHECK(b.len == (V380_RTP_INTERLEAVED_HEADER + V380_RTCP_SR_BYTES) +
                       (V380_RTP_INTERLEAVED_HEADER + V380_RTCP_BYE_BYTES));
    bye = g_out + b.len - V380_RTCP_BYE_BYTES;
    CHECK((bye[0] == 0x81u) && (bye[1] == V380_RTCP_PT_BYE));
    CHECK(be16(bye + 2) == 1u);
    CHECK(be32(bye + 4) == 0xdeadbeefu);
    /* No room: the report is refused without writing. */
    tiny.buf = scratch;
    tiny.cap = sizeof(scratch);
    tiny.len = 0u;
    CHECK(!v380_rtp_rtcp_sr(&tiny, 1u, 1u, 0u, 0u, 0u, 0u));
    CHECK(!v380_rtp_rtcp_bye(&tiny, 1u, 1u));
    CHECK(tiny.len == 0u);
    return 0;
}

static int params_wire_bytes(void)
{
    v380_rtp_stream s = {1u, 10u, 3u, 0u};
    v380_rtp_buf b = {g_out, sizeof(g_out), 0};
    size_t need = 0;
    CHECK(v380_rtp_params_bytes(sizeof(sps), sizeof(pps), &need));
    CHECK(need == (2u * 16u) + sizeof(sps) + sizeof(pps));
    CHECK(v380_rtp_put_single(&b, &s, sps, sizeof(sps), false));
    CHECK(v380_rtp_put_single(&b, &s, pps, sizeof(pps), false));
    CHECK(b.len == need);
    CHECK(s.seq == 12u);
    CHECK(!v380_rtp_params_bytes(0u, 1u, &need));
    CHECK(!v380_rtp_params_bytes(1389u, 1u, &need));
    return 0;
}

/* M5: 8 kHz PCMA RTP timestamp conversion and 160-byte packetization. */
static int pcma_packets(void)
{
    uint8_t pcm[V380_AUDIO_PACKET_BYTES];
    uint8_t scratch[16];
    v380_rtp_buf b = {g_out, sizeof(g_out), 0};
    v380_rtp_buf tiny = {scratch, sizeof(scratch), 0};
    v380_rtp_stream s = {0x55667788u, 65535u, 8000u, 2u};
    for (size_t i = 0; i < sizeof(pcm); i++) {
        pcm[i] = (uint8_t)(0x55u ^ (uint8_t)i);
    }
    CHECK(v380_rtp_audio_ts_from_us(0u, 0u) == 0u);
    CHECK(v380_rtp_audio_ts_from_us(1000000u, 0u) == 8000u);
    CHECK(v380_rtp_audio_ts_from_us(1000000u, 1u) == 8160u);
    CHECK(v380_rtp_audio_ts_from_us(1000000u, 2u) == 8320u);
    CHECK(v380_rtp_put_pcma(&b, &s, pcm, sizeof(pcm)));
    CHECK(b.len == V380_RTP_INTERLEAVED_HEADER + V380_RTP_HEADER_LEN +
                       V380_AUDIO_PACKET_BYTES);
    CHECK(s.seq == 65536u);
    CHECK((g_out[0] == V380_RTP_MAGIC) &&
          (v380_rtp_frame_channel(g_out) == 2u));
    CHECK(v380_rtp_frame_len(g_out) ==
          V380_RTP_HEADER_LEN + V380_AUDIO_PACKET_BYTES);
    CHECK((g_out[4] == 0x80u) && (g_out[5] == V380_RTP_PT_PCMA));
    CHECK((be16(g_out + 6) == 65535u) && (be32(g_out + 8) == 8000u) &&
          (be32(g_out + 12) == 0x55667788u));
    CHECK(memcmp(g_out + V380_RTP_INTERLEAVED_HEADER + V380_RTP_HEADER_LEN,
                 pcm, sizeof(pcm)) == 0);
    /* Wrong payload size or too-small output buffer is refused cleanly. */
    CHECK(!v380_rtp_put_pcma(&b, &s, pcm, sizeof(pcm) - 1u));
    CHECK(!v380_rtp_put_pcma(&b, &s, pcm, sizeof(pcm) + 1u));
    CHECK(!v380_rtp_put_pcma(&tiny, &s, pcm, sizeof(pcm)));
    CHECK((tiny.len == 0u) && (s.seq == 65536u));
    return 0;
}

/* --- capture-clock timeline (RTP/RTCP) -------------------------
 *
 * Synthetic publish-clock readings (microseconds since an arbitrary point)
 * and capture stamps (Unix ms). Video frames come 66 ms apart and audio
 * frames 60 ms apart, as on the tested camera; TL_T0 is the publish time of
 * the first unit. */

#define TL_BASE_MS UINT64_C(1700000000000)
#define TL_T0 UINT64_C(5000000)
#define TL_VIDEO_TICKS (66u * 90u) /* one video frame at 90 kHz */
#define TL_AUDIO_TICKS (3u * V380_AUDIO_PACKET_BYTES) /* one audio frame */

/* Video unit i of the regular cadence, published at now. */
static uint32_t tl_video(v380_rtp_timeline *tl, uint32_t i, uint64_t now)
{
    return v380_rtp_timeline_video(tl, TL_BASE_MS + (66u * (uint64_t)i), now);
}

/* Audio unit i of the regular cadence, published at now. */
static bool tl_audio(v380_rtp_timeline *tl, uint32_t i, uint64_t now,
                     uint32_t *start)
{
    return v380_rtp_timeline_audio(tl, TL_BASE_MS + (60u * (uint64_t)i), now,
                                   3u, start);
}

/* An audio frame captured at TL_BASE_MS + offset ms, published at now. */
static bool tl_audio_at(v380_rtp_timeline *tl, uint64_t offset, uint64_t now,
                        uint32_t *start)
{
    return v380_rtp_timeline_audio(tl, TL_BASE_MS + offset, now, 3u, start);
}

/* The timestamps follow the capture clock, not the arrival: frames the link
 * delivers in pairs keep their 66 ms spacing. */
static int timeline_follows_capture_clock(void)
{
    v380_rtp_timeline tl;
    v380_rtp_timeline_reset(&tl);
    static const uint64_t at[6] = {TL_T0,           TL_T0 + 2000u,
                                   TL_T0 + 132000u, TL_T0 + 134000u,
                                   TL_T0 + 266000u, TL_T0 + 267000u};
    uint32_t prev = tl_video(&tl, 0u, at[0]);
    CHECK(prev == v380_rtp_ts_from_us(TL_T0)); /* the first unit anchors */
    for (uint32_t i = 1u; i < 6u; i++) {
        uint32_t ts = tl_video(&tl, i, at[i]);
        CHECK(ts == prev + TL_VIDEO_TICKS);
        prev = ts;
    }
    CHECK(tl.video_last == prev);
    CHECK(tl.video_valid && tl.anchored && !tl.broken);
    CHECK(tl.adjust == V380_RTP_TL_ADJUST_NONE); /* nothing had to move */
    return 0;
}

/* Audio takes the video timeline: a frame captured 25 ms after the video unit
 * that anchored the clocks starts 25 ms after it, whenever it arrives. */
static int timeline_shares_the_tracks(void)
{
    v380_rtp_timeline tl;
    v380_rtp_timeline_reset(&tl);
    uint32_t start = 0u;
    CHECK(tl_video(&tl, 0u, TL_T0) == v380_rtp_ts_from_us(TL_T0));
    /* 120 ms after its capture: late, which leaves the timestamp alone. */
    CHECK(tl_audio_at(&tl, 25u, TL_T0 + 145000u, &start));
    CHECK(start == v380_rtp_audio_ts_from_us(TL_T0 + 25000u, 0u));
    /* The next frame arrived in the same burst: still contiguous. */
    CHECK(tl_audio_at(&tl, 85u, TL_T0 + 145200u, &start));
    CHECK(start ==
          v380_rtp_audio_ts_from_us(TL_T0 + 25000u, 0u) + TL_AUDIO_TICKS);
    CHECK(tl.audio_next == start + TL_AUDIO_TICKS);
    return 0;
}

/* The stamps of the camera's audio frames jitter by less than a frame: an
 * interval of 30 ms or 0, then 90 ms or 120 ms, stays contiguous. A hole in
 * the audio (frames are missing) is kept. */
static int timeline_audio_jitter_and_gaps(void)
{
    v380_rtp_timeline tl;
    v380_rtp_timeline_reset(&tl);
    static const uint64_t stamp[7] = {0u, 30u, 120u, 120u, 240u, 1300u, 1360u};
    static const uint64_t at[7] = {0u,      60000u,   120000u, 180000u,
                                   240000u, 1300000u, 1360000u};
    uint32_t start = 0u;
    for (uint32_t i = 0u; i < 7u; i++) {
        CHECK(v380_rtp_timeline_audio(&tl, TL_BASE_MS + stamp[i], TL_T0 + at[i],
                                      3u, &start));
        if (i <= 4u) {
            /* on the capture clock after the 30/90 pair, whatever arrived */
            CHECK(start ==
                  v380_rtp_audio_ts_from_us(TL_T0, 0u) + (i * TL_AUDIO_TICKS));
        } else if (i == 5u) {
            CHECK(start == v380_rtp_audio_ts_from_us(TL_T0 + 1300000u, 0u));
        } else {
            CHECK(start == v380_rtp_audio_ts_from_us(TL_T0 + 1300000u, 0u) +
                               TL_AUDIO_TICKS);
        }
    }
    return 0;
}

/* A unit that arrives sooner after its capture than the anchor unit did
 * pulls the timeline down to the lead limit; the audio already sent stays,
 * so the audio skips what no longer fits before it. */
static int timeline_pull_down_and_audio_skip(void)
{
    v380_rtp_timeline tl;
    v380_rtp_timeline_reset(&tl);
    uint32_t start = 0u;
    /* Captured at 0 and published at TL_T0: 300 ms after its capture. */
    CHECK(tl_audio(&tl, 0u, TL_T0, &start));
    uint32_t first = start;
    /* Captured 300 ms later, published 1 ms later: 299 ms ahead of the
     * publish clock, so the timeline comes down by 199 ms. */
    uint32_t ts =
        v380_rtp_timeline_video(&tl, TL_BASE_MS + 300u, TL_T0 + 1000u);
    CHECK(ts == v380_rtp_ts_from_us(TL_T0 + 1000u + V380_RTP_TL_LEAD_US));
    CHECK(tl.anchor ==
          ((int64_t)TL_T0 - (int64_t)(TL_BASE_MS * 1000u) - 199000));
    /* The adjustment is recorded for the server's log, anchor movement with
     * its sign. */
    CHECK((tl.adjust == V380_RTP_TL_ADJUST_PULL_DOWN) &&
          (tl.adjust_us == -199000));
    /* Three audio frames belong before the one already sent. */
    CHECK(!tl_audio(&tl, 1u, TL_T0 + 1100u, &start));
    CHECK(!tl_audio(&tl, 2u, TL_T0 + 1200u, &start));
    CHECK(!tl_audio(&tl, 3u, TL_T0 + 1300u, &start));
    /* The fourth follows the sent audio directly. */
    CHECK(tl_audio(&tl, 4u, TL_T0 + 1400u, &start));
    CHECK(start == first + TL_AUDIO_TICKS);
    /* From here the timeline leads by less than the limit and stays. */
    CHECK(v380_rtp_timeline_video(&tl, TL_BASE_MS + 366u, TL_T0 + 68000u) ==
          ts + TL_VIDEO_TICKS);
    CHECK(tl_audio(&tl, 5u, TL_T0 + 61000u, &start));
    CHECK(start == first + (2u * TL_AUDIO_TICKS));
    return 0;
}

/* A stall is not a slower link: the frames due during it arrive in a burst
 * and keep their capture times, the audio stays whole, and nothing moves. */
static int timeline_stall_and_catch_up(void)
{
    v380_rtp_timeline tl;
    v380_rtp_timeline_reset(&tl);
    uint32_t start = 0u;
    for (uint32_t i = 0u; i < 4u; i++) {
        CHECK(tl_video(&tl, i, TL_T0 + (66000u * (uint64_t)i)) ==
              v380_rtp_ts_from_us(TL_T0) + (i * TL_VIDEO_TICKS));
    }
    /* Units 4..47 were due between 264 ms and 3.1 s; they arrive at 3 s. */
    for (uint32_t i = 4u; i < 48u; i++) {
        uint64_t at = TL_T0 + 3004000u + (200u * (uint64_t)(i - 4u));
        CHECK(tl_video(&tl, i, at) ==
              v380_rtp_ts_from_us(TL_T0) + (i * TL_VIDEO_TICKS));
        CHECK(tl_audio(&tl, i, at + 100u, &start));
        CHECK(start ==
              v380_rtp_audio_ts_from_us(TL_T0, 0u) + (i * TL_AUDIO_TICKS));
    }
    /* Unit 48 is on time again, and so is the timeline. */
    CHECK(tl_video(&tl, 48u, TL_T0 + 3168000u) ==
          v380_rtp_ts_from_us(TL_T0) + (48u * TL_VIDEO_TICKS));
    CHECK(tl_audio(&tl, 48u, TL_T0 + 3168100u, &start));
    CHECK(start ==
          v380_rtp_audio_ts_from_us(TL_T0, 0u) + (48u * TL_AUDIO_TICKS));
    CHECK(!tl.broken);
    return 0;
}

/* A camera clock that runs 0.15 % fast over ten simulated minutes: its video
 * units pull the timeline down by sub-frame amounts over and over. The debt
 * accumulates until it covers whole audio frames, which are skipped while the
 * published audio timeline stays within one frame of the capture timeline. */
static int timeline_slow_clock_drift_keeps_audio_bounded(void)
{
    v380_rtp_timeline tl;
    v380_rtp_timeline_reset(&tl);
    uint32_t vi = 0u;
    uint32_t drops = 0u;
    uint32_t emitted = 0u;
    uint32_t last_next = 0u;
    bool have_next = false;
    for (uint32_t j = 0u; j < 10000u; j++) {
        uint64_t audio_capture_us = (uint64_t)j * 60000u;
        uint64_t audio_now = TL_T0 + ((audio_capture_us * 2000u) / 2003u);
        while ((vi < 10000u) && ((uint64_t)vi * 66000u <= audio_capture_us)) {
            uint64_t vcap = TL_BASE_MS + ((uint64_t)vi * 66u);
            uint64_t vnow = TL_T0 + (((uint64_t)vi * 66000u * 2000u) / 2003u);
            (void)v380_rtp_timeline_video(&tl, vcap, vnow);
            vi++;
        }
        uint64_t acap = TL_BASE_MS + ((uint64_t)j * 60u);
        uint32_t start = 0u;
        if (!v380_rtp_timeline_audio(&tl, acap, audio_now, 3u, &start)) {
            drops++;
            continue;
        }
        emitted++;
        if (have_next) {
            CHECK(start == last_next);
        }
        last_next = start + TL_AUDIO_TICKS;
        have_next = true;
        int64_t mapped = (int64_t)(acap * 1000u) + tl.anchor;
        uint32_t natural = v380_rtp_audio_ts_from_us((uint64_t)mapped, 0u);
        int32_t lead = (int32_t)(start - natural);
        CHECK((lead >= -(int32_t)TL_AUDIO_TICKS) &&
              (lead <= (int32_t)TL_AUDIO_TICKS));
    }
    CHECK((drops >= 10u) && (drops <= 20u));
    CHECK(emitted > 9000u);
    CHECK(!tl.broken);
    return 0;
}

/* A camera whose audio frames arrive 0.21 % faster than their nominal 60 ms
 * RTP duration, with its real 30/90 and 0/120 stamp jitter, while capture
 * timestamps and the publish clock stay on the same wall time (no video
 * pull-downs). The audio timeline must drop whole frames without adding
 * gap jumps or drifting ahead of the capture timeline. */
static int timeline_audio_clock_drift_without_pull_downs(void)
{
    static const uint64_t prefix[8] = {0u,   60u,  120u, 150u,
                                       240u, 240u, 360u, 420u};
    v380_rtp_timeline tl;
    v380_rtp_timeline_reset(&tl);
    uint32_t drops = 0u;
    uint32_t emitted = 0u;
    uint32_t last_next = 0u;
    bool have_next = false;
    for (uint32_t j = 0u; j < 10000u; j++) {
        uint64_t offset_ms = (((uint64_t)j / 8u) * 479u) + prefix[j % 8u];
        uint64_t now = TL_T0 + (offset_ms * 1000u);
        if ((j % 15u) == 0u) {
            (void)v380_rtp_timeline_video(&tl, TL_BASE_MS + offset_ms, now);
        }
        uint32_t start = 0u;
        if (!v380_rtp_timeline_audio(&tl, TL_BASE_MS + offset_ms, now, 3u,
                                     &start)) {
            drops++;
            continue;
        }
        emitted++;
        if (have_next) {
            CHECK(start == last_next);
        }
        last_next = start + TL_AUDIO_TICKS;
        have_next = true;
        int64_t mapped =
            (int64_t)((TL_BASE_MS + offset_ms) * 1000u) + tl.anchor;
        uint32_t natural = v380_rtp_audio_ts_from_us((uint64_t)mapped, 0u);
        int32_t lead = (int32_t)(start - natural);
        CHECK((lead >= -(int32_t)TL_AUDIO_TICKS) &&
              (lead <= (int32_t)TL_AUDIO_TICKS));
    }
    CHECK((drops >= 15u) && (drops <= 25u));
    CHECK(emitted + drops == 10000u);
    CHECK(!tl.broken);
    CHECK(tl.adjust == V380_RTP_TL_ADJUST_NONE);
    return 0;
}

/* A link that got slower shows a timeline that trails by more than a second
 * and does not catch up: it is re-anchored on the publish clock. */
static int timeline_reanchors_on_persistent_lag(void)
{
    v380_rtp_timeline tl;
    v380_rtp_timeline_reset(&tl);
    CHECK(tl_video(&tl, 0u, TL_T0) == v380_rtp_ts_from_us(TL_T0));
    for (uint32_t i = 1u; i <= 4u; i++) {
        CHECK(tl_video(&tl, i, TL_T0 + (66000u * (uint64_t)i) + 3000000u) ==
              v380_rtp_ts_from_us(TL_T0) + (i * TL_VIDEO_TICKS));
    }
    /* The fifth trailing unit that is not catching up re-anchors. */
    CHECK(tl_video(&tl, 5u, TL_T0 + 330000u + 3000000u) ==
          v380_rtp_ts_from_us(TL_T0 + 330000u + 3000000u));
    CHECK((tl.adjust == V380_RTP_TL_ADJUST_REANCHOR) &&
          (tl.adjust_us == 3000000));
    CHECK(tl_video(&tl, 6u, TL_T0 + 396000u + 3000000u) ==
          v380_rtp_ts_from_us(TL_T0 + 330000u + 3000000u) + TL_VIDEO_TICKS);
    return 0;
}

/* The capture clock steps (a time sync): the timeline goes on as if nothing
 * happened, whichever track meets the step first and whichever way it goes. */
static int timeline_camera_clock_steps(void)
{
    static const int64_t step[4] = {5000, -5000, 5000, -5000};
    static const bool audio_first[4] = {false, false, true, true};
    for (size_t c = 0u; c < 4u; c++) {
        v380_rtp_timeline tl;
        v380_rtp_timeline_reset(&tl);
        uint32_t start = 0u;
        CHECK(tl_video(&tl, 0u, TL_T0) == v380_rtp_ts_from_us(TL_T0));
        CHECK(tl_audio(&tl, 0u, TL_T0 + 100u, &start));
        uint64_t video = TL_BASE_MS + 66u + (uint64_t)step[c];
        uint64_t audio =
            60u + (uint64_t)step[c]; /* an offset for tl_audio_at */
        if (audio_first[c]) {
            CHECK(tl_audio_at(&tl, audio, TL_T0 + 60100u, &start));
            CHECK(v380_rtp_timeline_video(&tl, video, TL_T0 + 66000u) ==
                  v380_rtp_ts_from_us(TL_T0) + TL_VIDEO_TICKS);
        } else {
            CHECK(v380_rtp_timeline_video(&tl, video, TL_T0 + 66000u) ==
                  v380_rtp_ts_from_us(TL_T0) + TL_VIDEO_TICKS);
            CHECK(tl_audio_at(&tl, audio, TL_T0 + 60100u, &start));
        }
        /* One adjustment that undoes the step, whoever met it. */
        CHECK((tl.adjust == V380_RTP_TL_ADJUST_STEP) &&
              (tl.adjust_us == (-step[c] * 1000)));
        /* The audio frame after the step is contiguous, the video regular. */
        CHECK(start ==
              v380_rtp_audio_ts_from_us(TL_T0 + 100u, 0u) + TL_AUDIO_TICKS);
        CHECK(v380_rtp_timeline_video(&tl, video + 66u, TL_T0 + 132000u) ==
              v380_rtp_ts_from_us(TL_T0) + (2u * TL_VIDEO_TICKS));
        CHECK(!tl.broken);
    }
    return 0;
}

/* A capture clock that stands still lands each unit one publish interval
 * after the previous one; eight of them in a row abandon it, and the publish
 * clock stamps the stream until v380_rtp_timeline_reset. */
static int timeline_abandons_stuck_clock(void)
{
    v380_rtp_timeline tl;
    v380_rtp_timeline_reset(&tl);
    uint32_t start = 0u;
    /* The first unit anchors; each of the next eight repeats its stamp. */
    for (uint32_t i = 0u; i <= (uint32_t)V380_RTP_TL_SUSPECT; i++) {
        CHECK(v380_rtp_timeline_video(&tl, TL_BASE_MS,
                                      TL_T0 + (66000u * (uint64_t)i)) ==
              v380_rtp_ts_from_us(TL_T0) + (i * TL_VIDEO_TICKS));
    }
    CHECK(tl.broken);
    /* Any stamp now maps on the publish clock, and two units inside one
     * 90 kHz tick still never share a timestamp. */
    uint32_t a =
        v380_rtp_timeline_video(&tl, TL_BASE_MS + 123456u, TL_T0 + 600000u);
    CHECK(a == v380_rtp_ts_from_us(TL_T0 + 600000u));
    CHECK(v380_rtp_timeline_video(&tl, TL_BASE_MS, TL_T0 + 600005u) == a + 1u);
    CHECK(tl_audio(&tl, 0u, TL_T0 + 660000u, &start));
    CHECK(start == v380_rtp_audio_ts_from_us(TL_T0 + 660000u, 0u));
    CHECK(tl_audio(&tl, 0u, TL_T0 + 660100u, &start));
    CHECK(start ==
          v380_rtp_audio_ts_from_us(TL_T0 + 660000u, 0u) + TL_AUDIO_TICKS);
    /* A new camera session starts a new timeline. */
    v380_rtp_timeline_reset(&tl);
    CHECK(!tl.broken && !tl.anchored && !tl.video_valid && !tl.audio_valid);
    CHECK(tl_video(&tl, 0u, TL_T0 + 1000000u) ==
          v380_rtp_ts_from_us(TL_T0 + 1000000u));
    return 0;
}

/* Bad arguments are refused without touching the timeline. */
static int timeline_rejects_bad_arguments(void)
{
    v380_rtp_timeline tl;
    uint32_t start = 1u;
    v380_rtp_timeline_reset(&tl);
    v380_rtp_timeline_reset(NULL);
    CHECK(!v380_rtp_timeline_audio(&tl, TL_BASE_MS, TL_T0, 0u, &start));
    CHECK(!v380_rtp_timeline_audio(&tl, TL_BASE_MS, TL_T0, 3u, NULL));
    CHECK(!v380_rtp_timeline_audio(NULL, TL_BASE_MS, TL_T0, 3u, &start));
    CHECK(!v380_rtp_timeline_audio(
        &tl, TL_BASE_MS, TL_T0, (uint32_t)V380_AUDIO_MAX_PACKETS + 1u, &start));
    CHECK(!v380_rtp_timeline_audio(&tl, UINT64_MAX, TL_T0, 3u, &start));
    CHECK(!v380_rtp_timeline_audio(&tl, UINT64_C(9223372036854776), TL_T0, 3u,
                                   &start));
    CHECK(!v380_rtp_timeline_audio(&tl, TL_BASE_MS, UINT64_MAX, 3u, &start));
    CHECK(v380_rtp_timeline_video(NULL, TL_BASE_MS, TL_T0) ==
          v380_rtp_ts_from_us(TL_T0));
    CHECK(v380_rtp_timeline_video(&tl, UINT64_MAX, TL_T0) ==
          v380_rtp_ts_from_us(TL_T0));
    CHECK(v380_rtp_timeline_video(&tl, UINT64_C(9223372036854776), TL_T0) ==
          v380_rtp_ts_from_us(TL_T0));
    CHECK(!tl.anchored && (start == 1u));
    return 0;
}

/* Extreme but accepted timestamps must saturate instead of overflowing the
 * signed timeline arithmetic (UBSan-clean). */
static int timeline_extreme_timestamps(void)
{
    v380_rtp_timeline tl;
    v380_rtp_timeline_reset(&tl);
    uint64_t max_ms = (uint64_t)INT64_MAX / 1000u;
    uint32_t first = v380_rtp_timeline_video(&tl, max_ms, TL_T0);
    CHECK(first == v380_rtp_ts_from_us(TL_T0));
    /* A jump from the largest accepted timestamp to zero is a saturated
     * step; the timeline stays monotonic and defined. */
    uint32_t second = v380_rtp_timeline_video(&tl, 0u, TL_T0 + 66000u);
    CHECK((int32_t)(second - first) > 0);
    CHECK(tl.video_valid && !tl.broken);
    return 0;
}

int main(void)
{
    RUN(ts_from_monotonic_us);
    RUN(single_nal_packets);
    RUN(fu_a_fragments);
    RUN(fu_boundaries);
    RUN(start_codes_and_trailing_zeros);
    RUN(rejects_other_input);
    RUN(rtcp_packets);
    RUN(params_wire_bytes);
    RUN(pcma_packets);
    RUN(timeline_follows_capture_clock);
    RUN(timeline_shares_the_tracks);
    RUN(timeline_audio_jitter_and_gaps);
    RUN(timeline_pull_down_and_audio_skip);
    RUN(timeline_slow_clock_drift_keeps_audio_bounded);
    RUN(timeline_audio_clock_drift_without_pull_downs);
    RUN(timeline_stall_and_catch_up);
    RUN(timeline_reanchors_on_persistent_lag);
    RUN(timeline_camera_clock_steps);
    RUN(timeline_abandons_stuck_clock);
    RUN(timeline_rejects_bad_arguments);
    RUN(timeline_extreme_timestamps);
    return test_report();
}
