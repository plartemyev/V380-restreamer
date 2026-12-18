/* SPDX-License-Identifier: GPL-2.0-only */

/* RTP packetization and RTCP (PLAN.md section 11.4): H.264 and PCMA. The
 * wire conventions are documented in include/v380/rtp.h; this file is pure
 * buffer code. */

#include "v380/rtp.h"

#include "v380/assert.h"

#include <string.h>

/* Seconds between the NTP epoch (1900) and the Unix epoch (1970). */
#define V380_RTP_NTP_OFFSET 2208988800u
#define V380_RTP_FU_START 0x80u
#define V380_RTP_FU_END 0x40u
#define V380_RTP_MARKER 0x80u

typedef struct {
    size_t start; /* offset of the first NAL byte (after the start code) */
    size_t len;   /* NAL bytes, without start code and trailing zeros */
} v380_nal;

static void put_u16(uint8_t *p, uint16_t v)
{
    p[0] = (uint8_t)(v >> 8u);
    p[1] = (uint8_t)(v & 0xffu);
}

static void put_u32(uint8_t *p, uint32_t v)
{
    p[0] = (uint8_t)(v >> 24u);
    p[1] = (uint8_t)((v >> 16u) & 0xffu);
    p[2] = (uint8_t)((v >> 8u) & 0xffu);
    p[3] = (uint8_t)(v & 0xffu);
}

uint32_t v380_rtp_ts_from_us(uint64_t us)
{
    return (uint32_t)((us * (uint64_t)V380_RTP_CLOCK_HZ) / 1000000u);
}

uint32_t v380_rtp_audio_ts_from_us(uint64_t us, uint32_t packet)
{
    uint64_t samples = (us * (uint64_t)V380_RTP_AUDIO_CLOCK_HZ) / 1000000u;
    return (uint32_t)(samples +
                      ((uint64_t)packet * (uint64_t)V380_AUDIO_PACKET_BYTES));
}

/* --- capture-clock timeline ------------------------------------------------
 */

#define V380_RTP_TL_VIDEO 0u
#define V380_RTP_TL_AUDIO 1u
/* A trailing unit whose lead grew by less than this over the previous one
 * is not catching up. */
#define V380_RTP_TL_CATCH_US 30000u
/* Microseconds per tick of the audio clock. */
#define V380_RTP_TL_AUDIO_TICK_US 125u

/* Saturating signed arithmetic for timestamp/clock differences: a corrupt or
 * hostile media-header timestamp must not overflow the timeline math. These
 * are pure arithmetic helpers with no meaningful Boolean precondition. */
static int64_t sat_add(int64_t a, int64_t b)
{
    if ((b > 0) && (a > (INT64_MAX - b))) {
        return INT64_MAX;
    }
    if ((b < 0) && (a < (INT64_MIN - b))) {
        return INT64_MIN;
    }
    return a + b;
}

static int64_t sat_sub(int64_t a, int64_t b)
{
    if ((b < 0) && (a > (INT64_MAX + b))) {
        return INT64_MAX;
    }
    if ((b > 0) && (a < (INT64_MIN + b))) {
        return INT64_MIN;
    }
    return a - b;
}

void v380_rtp_timeline_reset(v380_rtp_timeline *tl)
{
    if (!V380_ASSERT(tl != NULL)) {
        return;
    }
    (void)memset(tl, 0, sizeof(*tl));
}

/* Moves the anchor by shift, the difference between the publish and the
 * capture interval of two units, so the timeline stays continuous. The
 * remembered stamp of the other track follows only while it agreed with the
 * old anchor: a unit that already carried the new capture clock did not. */
static void timeline_correct(v380_rtp_timeline *tl, unsigned other,
                             int64_t shift)
{
    if (!V380_ASSERT(tl != NULL) || !V380_ASSERT(other <= V380_RTP_TL_AUDIO)) {
        return;
    }
    int64_t anchor = tl->anchor;
    tl->anchor = sat_add(tl->anchor, shift);
    tl->adjust = V380_RTP_TL_ADJUST_STEP;
    tl->adjust_us = shift;
    bool old_clock =
        tl->have[other] &&
        (sat_sub(sat_add(tl->capture_us[other], anchor),
                 (int64_t)tl->now_us[other]) >=
         -(int64_t)V380_RTP_TL_WILD_US);
    if (old_clock) {
        tl->capture_us[other] = sat_sub(tl->capture_us[other], shift);
    }
}

/* Publish-clock position of a unit. A capture interval that went backwards,
 * stood still (video only: audio stamps may tie) or overshot the publish
 * interval is a step of the capture clock: the anchor takes the difference.
 * Eight unusable intervals in a row abandon the capture clock. */
static int64_t timeline_map(v380_rtp_timeline *tl, unsigned track,
                            int64_t capture_us, int64_t now)
{
    if (!V380_ASSERT((tl != NULL) && (track <= V380_RTP_TL_AUDIO))) {
        return now;
    }
    if (!tl->anchored) {
        tl->anchor = sat_sub(now, capture_us);
        tl->anchored = true;
    }
    if (tl->have[track]) {
        int64_t d_capture = sat_sub(capture_us, tl->capture_us[track]);
        int64_t d_now = sat_sub(now, (int64_t)tl->now_us[track]);
        bool unusable =
            (sat_sub(d_capture, d_now) > (int64_t)V380_RTP_TL_WILD_US) ||
            (d_capture < 0) ||
            ((track == V380_RTP_TL_VIDEO) && (d_capture == 0));
        if (unusable) {
            timeline_correct(tl, 1u - track, sat_sub(d_now, d_capture));
            if (tl->suspect < UINT8_MAX) {
                tl->suspect++;
            }
        } else if (track == V380_RTP_TL_VIDEO) {
            tl->suspect = 0u; /* the capture clock advanced as time did */
        }
        if (tl->suspect >= (uint8_t)V380_RTP_TL_SUSPECT) {
            tl->broken = true;
        }
    }
    return tl->broken ? now : sat_add(capture_us, tl->anchor);
}

/* Keeps the video timeline within V380_RTP_TL_LEAD_US of the publish clock
 * and re-anchors one that trails it for good. */
static void timeline_window(v380_rtp_timeline *tl, int64_t *mapped, int64_t now)
{
    if (!V380_ASSERT((tl != NULL) && (mapped != NULL))) {
        return;
    }
    int64_t lead = sat_sub(*mapped, now);
    if (lead > (int64_t)V380_RTP_TL_LEAD_US) {
        /* Ahead of the publish clock: the timeline comes down to the limit.
         * The audio already sent stays where it is, so the audio skips what
         * no longer fits before it. */
        int64_t pull = sat_sub(lead, (int64_t)V380_RTP_TL_LEAD_US);
        uint64_t ticks = (uint64_t)pull / V380_RTP_TL_AUDIO_TICK_US;
        tl->anchor = sat_sub(tl->anchor, pull);
        tl->adjust = V380_RTP_TL_ADJUST_PULL_DOWN;
        tl->adjust_us = -pull;
        *mapped = sat_add(now, (int64_t)V380_RTP_TL_LEAD_US);
        tl->audio_skip = (ticks > (uint64_t)(UINT32_MAX - tl->audio_skip))
                             ? UINT32_MAX
                             : tl->audio_skip + (uint32_t)ticks;
        tl->lagging = 0u;
        lead = (int64_t)V380_RTP_TL_LEAD_US;
    } else if (lead < -(int64_t)V380_RTP_TL_LAG_US) {
        /* Trailing: harmless while the units catch up (a stall); a link that
         * got slower shows a lead that stays. */
        if (lead >= sat_add(tl->last_lead, (int64_t)V380_RTP_TL_CATCH_US)) {
            tl->lagging = 0u;
        } else if (tl->lagging < UINT8_MAX) {
            tl->lagging++;
        }
        if (tl->lagging >= (uint8_t)V380_RTP_TL_LAG_UNITS) {
            int64_t shift = sat_sub(now, *mapped);
            tl->adjust = V380_RTP_TL_ADJUST_REANCHOR;
            tl->adjust_us = shift;
            tl->anchor = sat_add(tl->anchor, shift);
            *mapped = now;
            tl->lagging = 0u;
            lead = 0;
        }
    } else {
        tl->lagging = 0u;
    }
    tl->last_lead = lead;
}

uint32_t v380_rtp_timeline_video(v380_rtp_timeline *tl, uint64_t capture_ms,
                                 uint64_t now_us)
{
    if (!V380_ASSERT(tl != NULL) ||
        !V380_ASSERT(capture_ms <= ((uint64_t)INT64_MAX / 1000u)) ||
        !V380_ASSERT(now_us <= (uint64_t)INT64_MAX)) {
        return v380_rtp_ts_from_us(now_us);
    }
    int64_t capture_us = (int64_t)(capture_ms * 1000u);
    int64_t now = (int64_t)now_us;
    int64_t mapped = timeline_map(tl, V380_RTP_TL_VIDEO, capture_us, now);
    if (!tl->broken) {
        timeline_window(tl, &mapped, now);
    }
    tl->capture_us[V380_RTP_TL_VIDEO] = capture_us;
    tl->now_us[V380_RTP_TL_VIDEO] = now_us;
    tl->have[V380_RTP_TL_VIDEO] = true;
    uint32_t ts = v380_rtp_ts_from_us((uint64_t)mapped);
    /* Never at or below the previous unit: a pulled-down or corrected
     * timeline can name an instant the last unit already took. */
    if (tl->video_valid && ((int32_t)(ts - tl->video_last) <= 0)) {
        ts = tl->video_last + 1u;
    }
    tl->video_last = ts;
    tl->video_valid = true;
    return ts;
}

bool v380_rtp_timeline_audio(v380_rtp_timeline *tl, uint64_t capture_ms,
                             uint64_t now_us, uint32_t packets, uint32_t *start)
{
    if (!V380_ASSERT((tl != NULL) && (start != NULL)) ||
        !V380_ASSERT((packets > 0u) &&
                     (packets <= (uint32_t)V380_AUDIO_MAX_PACKETS)) ||
        !V380_ASSERT(capture_ms <= ((uint64_t)INT64_MAX / 1000u)) ||
        !V380_ASSERT(now_us <= (uint64_t)INT64_MAX)) {
        return false;
    }
    int64_t capture_us = (int64_t)(capture_ms * 1000u);
    int64_t now = (int64_t)now_us;
    int64_t mapped = timeline_map(tl, V380_RTP_TL_AUDIO, capture_us, now);
    tl->capture_us[V380_RTP_TL_AUDIO] = capture_us;
    tl->now_us[V380_RTP_TL_AUDIO] = now_us;
    tl->have[V380_RTP_TL_AUDIO] = true;
    uint32_t frame = packets * (uint32_t)V380_AUDIO_PACKET_BYTES;
    uint32_t half = frame / 2u;
    uint32_t natural = v380_rtp_audio_ts_from_us((uint64_t)mapped, 0u);
    if (!tl->audio_valid) {
        *start = natural;
        /* Nothing was sent on the pulled-down timeline yet: no audio has to
         * make room. */
        tl->audio_skip = 0u;
    } else if (tl->audio_skip >= half) {
        /* The timeline was pulled down: this frame belongs before audio
         * already sent. */
        tl->audio_skip =
            (tl->audio_skip > frame) ? (tl->audio_skip - frame) : 0u;
        return false;
    } else {
        tl->audio_skip = 0u;
        /* Contiguous unless the camera left a gap of more than half a frame:
         * the stamps of its audio frames jitter by less than that. */
        *start = ((int32_t)(natural - tl->audio_next) > (int32_t)half)
                     ? natural
                     : tl->audio_next;
    }
    tl->audio_next = *start + frame;
    tl->audio_valid = true;
    return true;
}

/* Length of the Annex-B start code at the buffer start (two or more
 * zeros followed by 0x01), or 0 when there is none. */
static size_t start_code_len(const uint8_t *p, size_t len)
{
    if (!V380_ASSERT((p != NULL) || (len == 0u))) {
        return 0;
    }
    size_t zeros = 0;
    while ((zeros < len) && (p[zeros] == 0u)) {
        zeros++;
    }
    if ((zeros < 2u) || (zeros >= len) || (p[zeros] != 1u)) {
        return 0;
    }
    return zeros + 1u;
}

/* Offset of the next 00 00 01 from the buffer start, or len. */
static size_t find_start_code(const uint8_t *p, size_t len)
{
    if (!V380_ASSERT((p != NULL) || (len == 0u))) {
        return len; /* nothing to scan: no next unit */
    }
    for (size_t i = 0; (i + 3u) <= len; i++) {
        if ((p[i] == 0u) && (p[i + 1u] == 0u) && (p[i + 2u] == 1u)) {
            return i;
        }
    }
    return len;
}

/* Steps *pos to the NAL unit that starts there. The position must sit on
 * a start code; afterwards it is the offset of the following start code
 * (or len), so every call advances by at least the start code length. */
static bool next_nal(const uint8_t *au, size_t len, size_t *pos, v380_nal *nal)
{
    if (!V380_ASSERT(au != NULL) || !V380_ASSERT(pos != NULL) ||
        !V380_ASSERT(nal != NULL) || !V380_ASSERT(*pos < len)) {
        return false;
    }
    size_t sc = start_code_len(au + *pos, len - *pos);
    if (sc == 0u) {
        return false; /* the buffer is not Annex-B */
    }
    size_t start = *pos + sc;
    size_t next = find_start_code(au + start, len - start);
    size_t n = next;
    /* Bytes of a longer start code and trailing_zero_8bits are not part
     * of the NAL unit. */
    while ((n > 0u) && (au[start + n - 1u] == 0u)) {
        n--;
    }
    *pos = start + next;
    nal->start = start;
    nal->len = n;
    return true;
}

/* Interleaved bytes of one NAL unit. */
static bool nal_bytes(size_t nal_len, size_t *out)
{
    if (!V380_ASSERT(out != NULL) || !V380_ASSERT(nal_len > 0u)) {
        return false;
    }
    const size_t fixed =
        (size_t)V380_RTP_INTERLEAVED_HEADER + (size_t)V380_RTP_HEADER_LEN;
    if (nal_len <= (size_t)V380_RTP_NAL_SINGLE_MAX) {
        return v380_util_size_add(fixed, nal_len, out);
    }
    /* The NAL header byte travels in the FU headers, not in the payload. */
    size_t payload = nal_len - 1u;
    size_t fragments = ((payload - 1u) / (size_t)V380_RTP_FU_CHUNK) + 1u;
    if (!V380_ASSERT(
            fragments <=
            ((size_t)V380_FRAME_MAX_SIZE / (size_t)V380_RTP_FU_CHUNK + 2u))) {
        return false;
    }
    return v380_util_size_add(payload, fragments * (fixed + 2u), out);
}

bool v380_rtp_au_bytes(const uint8_t *au, size_t len, size_t *out)
{
    if (!V380_ASSERT((au != NULL) || (len == 0u)) ||
        !V380_ASSERT(out != NULL)) {
        return false;
    }
    size_t total = 0;
    size_t pos = 0;
    for (uint32_t n = 0; pos < len; n++) {
        if (!V380_ASSERT(n < (uint32_t)V380_H264_MAX_NALS)) {
            return false;
        }
        v380_nal nal;
        size_t bytes = 0;
        if (!next_nal(au, len, &pos, &nal)) {
            return false;
        }
        if (nal.len == 0u) {
            continue; /* empty NAL between start codes: not a packet */
        }
        if (!nal_bytes(nal.len, &bytes) ||
            !v380_util_size_add(total, bytes, &total)) {
            return false;
        }
    }
    *out = total;
    return true;
}

bool v380_rtp_params_bytes(size_t sps_len, size_t pps_len, size_t *out)
{
    size_t sps_bytes = 0;
    size_t pps_bytes = 0;
    if (!V380_ASSERT(out != NULL) ||
        !V380_ASSERT((sps_len > 0u) &&
                     (sps_len <= (size_t)V380_RTP_NAL_SINGLE_MAX)) ||
        !V380_ASSERT((pps_len > 0u) &&
                     (pps_len <= (size_t)V380_RTP_NAL_SINGLE_MAX))) {
        return false;
    }
    if (!nal_bytes(sps_len, &sps_bytes) || !nal_bytes(pps_len, &pps_bytes)) {
        return false;
    }
    return v380_util_size_add(sps_bytes, pps_bytes, out);
}

/* Appends one interleaved frame: the four-byte prefix followed by two
 * byte runs (a packet header and its payload). */
static bool put_frame(v380_rtp_buf *b, uint8_t channel, const uint8_t *head,
                      size_t head_len, const uint8_t *body, size_t body_len)
{
    if (!V380_ASSERT(b != NULL) || !V380_ASSERT(b->buf != NULL) ||
        !V380_ASSERT(b->len <= b->cap) ||
        !V380_ASSERT((head != NULL) || (head_len == 0u)) ||
        !V380_ASSERT((body != NULL) || (body_len == 0u))) {
        return false;
    }
    size_t packet_len = 0;
    size_t total = 0;
    if (!v380_util_size_add(head_len, body_len, &packet_len) ||
        !v380_util_size_add(V380_RTP_INTERLEAVED_HEADER, packet_len, &total) ||
        !V380_ASSERT(packet_len <= (size_t)UINT16_MAX)) {
        return false;
    }
    if (total > (b->cap - b->len)) {
        return false;
    }
    uint8_t *p = b->buf + b->len;
    p[0] = V380_RTP_MAGIC;
    p[1] = channel;
    put_u16(p + 2u, (uint16_t)packet_len);
    (void)memcpy(p + V380_RTP_INTERLEAVED_HEADER, head, head_len);
    if (body_len > 0u) {
        (void)memcpy(p + V380_RTP_INTERLEAVED_HEADER + head_len, body,
                     body_len);
    }
    b->len += total;
    return true;
}

static void rtp_header(uint8_t *h, const v380_rtp_stream *s, bool marker,
                       uint8_t pt)
{
    if (!V380_ASSERT((h != NULL) && (s != NULL))) {
        return;
    }
    h[0] = (uint8_t)(2u << 6u); /* V=2, P=0, X=0, CC=0 */
    h[1] = (uint8_t)((marker ? V380_RTP_MARKER : 0u) | pt);
    put_u16(h + 2u, v380_rtp_seq16(s->seq));
    put_u32(h + 4u, s->timestamp);
    put_u32(h + 8u, s->ssrc);
}

bool v380_rtp_put_single(v380_rtp_buf *out, v380_rtp_stream *s,
                         const uint8_t *nal, size_t nal_len, bool marker)
{
    if (!V380_ASSERT(out != NULL) || !V380_ASSERT(s != NULL) ||
        !V380_ASSERT(nal != NULL) ||
        !V380_ASSERT((nal_len > 0u) &&
                     (nal_len <= (size_t)V380_RTP_NAL_SINGLE_MAX))) {
        return false;
    }
    uint8_t h[V380_RTP_HEADER_LEN];
    rtp_header(h, s, marker, V380_RTP_PT_H264);
    if (!put_frame(out, s->channel, h, sizeof(h), nal, nal_len)) {
        return false;
    }
    s->seq++;
    return true;
}

bool v380_rtp_put_pcma(v380_rtp_buf *out, v380_rtp_stream *s,
                       const uint8_t *pcm, size_t len)
{
    if (!V380_ASSERT((out != NULL) && (s != NULL) && (pcm != NULL)) ||
        !V380_ASSERT(len == (size_t)V380_AUDIO_PACKET_BYTES)) {
        return false;
    }
    uint8_t h[V380_RTP_HEADER_LEN];
    rtp_header(h, s, false, V380_RTP_PT_PCMA);
    if (!put_frame(out, s->channel, h, sizeof(h), pcm, len)) {
        return false;
    }
    s->seq++;
    return true;
}

void v380_rtp_enc_init(v380_rtp_enc *enc, const uint8_t *au, size_t len)
{
    if (!V380_ASSERT(enc != NULL)) {
        return;
    }
    (void)memset(enc, 0, sizeof(*enc));
    if (!V380_ASSERT((au != NULL) || (len == 0u))) {
        return;
    }
    enc->au = au;
    enc->len = len;
}

/* Moves to the next NAL unit that has payload. */
static v380_rtp_step enc_advance(v380_rtp_enc *enc)
{
    if (!V380_ASSERT(enc != NULL)) {
        return V380_RTP_STEP_BAD;
    }
    while (enc->pos < enc->len) {
        v380_nal nal;
        if (!next_nal(enc->au, enc->len, &enc->pos, &nal)) {
            return V380_RTP_STEP_BAD;
        }
        if (nal.len == 0u) {
            continue;
        }
        enc->nal = enc->au + nal.start;
        enc->nal_len = nal.len;
        enc->nal_off = 0;
        /* pos is the end of this NAL unit: the marker closes the unit. */
        enc->nal_last = (enc->pos == enc->len);
        return V380_RTP_STEP_PACKET;
    }
    return V380_RTP_STEP_DONE;
}

/* RFC 6184 section 5.8: the FU indicator keeps F and nal_ref_idc and
 * carries type 28; the FU header carries the original type and the S and
 * E bits; the payload is the NAL unit without its first byte. */
static v380_rtp_step enc_fragment(v380_rtp_enc *enc, v380_rtp_buf *out,
                                  v380_rtp_stream *s)
{
    if (!V380_ASSERT((enc != NULL) && (out != NULL) && (s != NULL)) ||
        !V380_ASSERT(enc->nal_len > (size_t)V380_RTP_NAL_SINGLE_MAX) ||
        !V380_ASSERT((enc->nal != NULL) &&
                     (enc->nal_off < enc->nal_len - 1u))) {
        return V380_RTP_STEP_BAD;
    }
    size_t payload = enc->nal_len - 1u;
    size_t n = payload - enc->nal_off;
    if (n > (size_t)V380_RTP_FU_CHUNK) {
        n = (size_t)V380_RTP_FU_CHUNK;
    }
    bool first = (enc->nal_off == 0u);
    bool last = ((enc->nal_off + n) == payload);
    uint8_t h[V380_RTP_HEADER_LEN + 2u];
    rtp_header(h, s, enc->nal_last && last, V380_RTP_PT_H264);
    h[V380_RTP_HEADER_LEN] = (uint8_t)((enc->nal[0] & 0xe0u) | V380_RTP_FU_A);
    h[V380_RTP_HEADER_LEN + 1u] =
        (uint8_t)((enc->nal[0] & 0x1fu) | (first ? V380_RTP_FU_START : 0u) |
                  (last ? V380_RTP_FU_END : 0u));
    if (!put_frame(out, s->channel, h, sizeof(h), enc->nal + 1u + enc->nal_off,
                   n)) {
        return V380_RTP_STEP_BAD;
    }
    s->seq++;
    enc->nal_off += n;
    return V380_RTP_STEP_PACKET;
}

/* True when every payload byte of the current NAL unit was emitted. The
 * payload excludes the first byte of fragmented units. */
static bool enc_exhausted(const v380_rtp_enc *enc)
{
    /* Before the first unit, and after the last one, there is nothing
     * left to emit: step to the next unit (which may not exist). */
    if (!V380_ASSERT(enc != NULL) || (enc->nal_len == enc->nal_off)) {
        return true;
    }
    size_t payload = (enc->nal_len <= (size_t)V380_RTP_NAL_SINGLE_MAX)
                         ? enc->nal_len
                         : enc->nal_len - 1u;
    return enc->nal_off == payload;
}

v380_rtp_step v380_rtp_next(v380_rtp_enc *enc, v380_rtp_buf *out,
                            v380_rtp_stream *s)
{
    if (!V380_ASSERT(enc != NULL) || !V380_ASSERT(out != NULL) ||
        !V380_ASSERT(s != NULL) ||
        !V380_ASSERT((enc->au != NULL) || (enc->len == 0u))) {
        return V380_RTP_STEP_BAD;
    }
    if (enc_exhausted(enc)) {
        v380_rtp_step st = enc_advance(enc);
        if (st != V380_RTP_STEP_PACKET) {
            return st;
        }
    }
    if (enc->nal_len > (size_t)V380_RTP_NAL_SINGLE_MAX) {
        return enc_fragment(enc, out, s);
    }
    if (!v380_rtp_put_single(out, s, enc->nal, enc->nal_len, enc->nal_last)) {
        return V380_RTP_STEP_BAD;
    }
    enc->nal_off = enc->nal_len;
    return V380_RTP_STEP_PACKET;
}

bool v380_rtp_rtcp_sr(v380_rtp_buf *out, uint32_t ssrc, uint8_t channel,
                      uint64_t ntp_ms, uint32_t rtp_ts, uint32_t packets,
                      uint32_t octets)
{
    if (!V380_ASSERT(out != NULL)) {
        return false;
    }
    uint8_t pkt[V380_RTCP_SR_BYTES];
    pkt[0] = (uint8_t)(2u << 6u); /* V=2, P=0, RC=0 */
    pkt[1] = V380_RTCP_PT_SR;
    put_u16(pkt + 2u, V380_RTCP_SR_WORDS);
    put_u32(pkt + 4u, ssrc);
    put_u32(pkt + 8u, (uint32_t)((ntp_ms / 1000u) + V380_RTP_NTP_OFFSET));
    put_u32(pkt + 12u, (uint32_t)(((ntp_ms % 1000u) << 32u) / 1000u));
    put_u32(pkt + 16u, rtp_ts);
    put_u32(pkt + 20u, packets);
    put_u32(pkt + 24u, octets);
    return put_frame(out, channel, pkt, sizeof(pkt), NULL, 0u);
}

bool v380_rtp_rtcp_bye(v380_rtp_buf *out, uint32_t ssrc, uint8_t channel)
{
    if (!V380_ASSERT(out != NULL)) {
        return false;
    }
    uint8_t pkt[V380_RTCP_BYE_BYTES];
    pkt[0] = (uint8_t)((2u << 6u) | 1u); /* V=2, P=0, SC=1 */
    pkt[1] = V380_RTCP_PT_BYE;
    put_u16(pkt + 2u, V380_RTCP_BYE_WORDS);
    put_u32(pkt + 4u, ssrc);
    return put_frame(out, channel, pkt, sizeof(pkt), NULL, 0u);
}
