/* SPDX-License-Identifier: GPL-2.0-only */

/* RTP unit tests (PLAN.md sections 11.4 and 17): H.264 packetization
 * (single NAL unit packets, FU-A boundaries, marker bit, sequence and
 * timestamp wrap), the wire-size estimate, and the RTCP sender report and
 * BYE. All inputs are synthetic. */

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
    return test_report();
}
