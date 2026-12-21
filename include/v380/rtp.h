/* SPDX-License-Identifier: GPL-2.0-only */

/* RTP for the RTSP server (RFC 3550, RFC 6184):
 * H.264 packetization, PCMA packets, the RTCP sender report, and RTCP BYE.
 * Every packet is emitted as an RTSP interleaved frame, "$" channel
 * length:u16be packet, which is the wire form of the TCP transport; the UDP
 * transport strips the four header bytes and sends the rest as one datagram.
 *
 * Pure functions over a caller-owned v380_rtp_buf: no sockets, no
 * allocation, no clocks. The module performs no I/O; the RTSP server
 * drives it. */

#ifndef V380_RTP_H
#define V380_RTP_H

#include "v380/audio.h"
#include "v380/frame.h"
#include "v380/util.h"

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

/* Dynamic payload type of the H.264 track (SDP). */
#define V380_RTP_PT_H264 96u
/* Static payload type of the PCMA audio track: G.711 A-law, 8 kHz. */
#define V380_RTP_PT_PCMA 8u
/* First byte of an RTSP interleaved frame. */
#define V380_RTP_MAGIC '$'
#define V380_RTP_HEADER_LEN ((size_t)12u)
#define V380_RTP_INTERLEAVED_HEADER ((size_t)4u)
/* Largest emitted packet, interleaved header included: 1400 bytes of RTP
 * (the 1400-byte MTU) leave 1388 bytes for a single NAL unit
 * and 1386 bytes per FU-A fragment after the two fragment header bytes. */
#define V380_RTP_PACKET_MAX ((size_t)1400u)
#define V380_RTP_WIRE_MAX (V380_RTP_PACKET_MAX + V380_RTP_INTERLEAVED_HEADER)
#define V380_RTP_NAL_SINGLE_MAX (V380_RTP_PACKET_MAX - V380_RTP_HEADER_LEN)
#define V380_RTP_FU_CHUNK (V380_RTP_PACKET_MAX - V380_RTP_HEADER_LEN - 2u)
#define V380_RTP_FU_A 28u
#define V380_RTP_CLOCK_HZ 90000u
#define V380_RTP_AUDIO_CLOCK_HZ 8000u
#define V380_RTCP_PT_SR 200u
#define V380_RTCP_PT_BYE 203u
/* RTCP length fields count 32-bit words after the first eight bytes. */
#define V380_RTCP_SR_WORDS 6u
#define V380_RTCP_BYE_WORDS 1u
/* Sender report: header, SSRC, NTP, RTP time, packet and octet counts. */
#define V380_RTCP_SR_BYTES ((size_t)((V380_RTCP_SR_WORDS + 1u) * 4u))
#define V380_RTCP_BYE_BYTES ((size_t)((V380_RTCP_BYE_WORDS + 1u) * 4u))

/* Bounded append-only byte writer; cap counts the bytes available from
 * buf and len those already written. */
typedef struct {
    uint8_t *buf;
    size_t cap;
    size_t len;
} v380_rtp_buf;

/* Identity carried by the RTP packets of one track of a client. seq is a
 * free-running counter of the next packet; its low 16 bits go on the wire.
 * Each track (video, audio) has its own sequence, SSRC, and channel. */
typedef struct {
    uint32_t ssrc;
    uint32_t seq;
    uint32_t timestamp; /* one value per video access unit, per audio packet */
    uint8_t channel;    /* interleaved channel of the data packets */
} v380_rtp_stream;

/* The sequence number as it appears on the wire and in RTSP RTP-Info. */
static inline uint16_t v380_rtp_seq16(uint32_t seq)
{
    return (uint16_t)(seq & 0xffffu);
}

/* 90 kHz timestamp of a monotonic microsecond reading (wraps mod 2^32). */
uint32_t v380_rtp_ts_from_us(uint64_t us);

/* 8 kHz timestamp of the packet'th 20 ms packet of an audio frame
 * published at us: the same clock as the video, 160 ticks per packet
 * (wraps mod 2^32). */
uint32_t v380_rtp_audio_ts_from_us(uint64_t us, uint32_t packet);

/* --- capture-clock timeline (RTP/RTCP) -------------------------
 *
 * Every camera frame carries its capture instant in the media header. The
 * RTP timestamps of a stream are that capture clock carried onto the
 * service's publish clock: delivery jitter and the stalls of the link stay
 * out of the stream, and audio and video keep the relation the camera gave
 * them. The first unit published anchors the two clocks. The capture clock
 * is corrected when it steps and abandoned for the session when it cannot be
 * trusted; the publish clock then stamps the units, as it did before M9. */

/* The timeline may lead the publish clock by at most this much: a unit
 * that arrives sooner after its capture than the anchor unit did pulls it
 * down. A leading timeline makes a client that schedules by sender reports
 * hold every unit. */
#define V380_RTP_TL_LEAD_US 100000u
/* Trailing the publish clock costs nothing while the units catch up (a
 * stall); a timeline that trails by more than this for V380_RTP_TL_LAG_UNITS
 * video units without catching up is re-anchored (a link that got slower). */
#define V380_RTP_TL_LAG_US 1000000u
#define V380_RTP_TL_LAG_UNITS 5u
/* A capture interval that exceeds the publish interval by more than this
 * between two units of a track is a step of the capture clock. */
#define V380_RTP_TL_WILD_US 500000u
/* Consecutive units with an unusable capture interval that abandon it. */
#define V380_RTP_TL_SUSPECT 8u

/* The last adjustment of a timeline's anchor, for the server to log and
 * clear. */
typedef enum {
    V380_RTP_TL_ADJUST_NONE = 0,
    V380_RTP_TL_ADJUST_PULL_DOWN, /* a unit led the publish clock by too much */
    V380_RTP_TL_ADJUST_REANCHOR,  /* the timeline trailed for good */
    V380_RTP_TL_ADJUST_STEP       /* the capture clock stepped */
} v380_rtp_timeline_adjust;

typedef struct {
    int64_t anchor;        /* publish clock us minus capture clock us */
    int64_t capture_us[2]; /* capture clock us of the last unit, video, audio */
    uint64_t now_us[2];    /* publish clock us of the same units */
    int64_t last_lead; /* lead of the last video unit over the publish clock */
    int64_t adjust_us; /* by how much the anchor last moved, signed */
    uint32_t video_last; /* RTP timestamp of the last video unit */
    uint32_t audio_next; /* RTP timestamp where the next audio frame starts */
    uint64_t audio_skip_us; /* audio-clock us a pull-down takes out of it */
    v380_rtp_timeline_adjust adjust; /* the last adjustment, uncleared */
    uint8_t suspect; /* consecutive units with an unusable interval */
    uint8_t lagging; /* trailing video units that are not catching up */
    bool have[2];    /* capture_us and now_us hold a unit of the track */
    bool anchored;
    bool broken;      /* the capture clock was abandoned this session */
    bool reported;    /* its abandonment was logged */
    bool video_valid; /* video_last names a published unit */
    bool audio_valid; /* audio_next is placed */
} v380_rtp_timeline;

/* Forgets the anchor and any verdict on the capture clock: a camera stream
 * that went down starts a new timeline when it returns. */
void v380_rtp_timeline_reset(v380_rtp_timeline *tl);

/* RTP timestamp (90 kHz) of a video unit the camera stamped capture_ms
 * (Unix milliseconds, its media header), published at now_us (publish
 * clock, monotonic microseconds). */
uint32_t v380_rtp_timeline_video(v380_rtp_timeline *tl, uint64_t capture_ms,
                                 uint64_t now_us);

/* Places an audio frame of packets 20 ms packets stamped capture_ms on the
 * same timeline: *start receives the RTP timestamp (8 kHz) of its first
 * packet and the result is true. Pull-downs accumulate as debt; false when
 * the debt covers a whole frame that belongs before audio already sent, so
 * the caller drops it and the remainder stays below one frame. */
[[nodiscard]] bool v380_rtp_timeline_audio(v380_rtp_timeline *tl,
                                           uint64_t capture_ms, uint64_t now_us,
                                           uint32_t packets, uint32_t *start);

/* Interleaved frame length and channel of a four-byte prefix. */
static inline uint16_t v380_rtp_frame_len(const uint8_t *prefix)
{
    return (uint16_t)(((uint32_t)prefix[2] << 8u) | (uint32_t)prefix[3]);
}

static inline uint8_t v380_rtp_frame_channel(const uint8_t *prefix)
{
    return prefix[1];
}

/* Interleaved bytes the packetizer emits for this access unit; false
 * when it is larger than the frame cap. */
[[nodiscard]] bool v380_rtp_au_bytes(const uint8_t *au, size_t len,
                                     size_t *out);

/* Interleaved bytes of a parameter-set prefix (SPS and PPS packets). */
[[nodiscard]] bool v380_rtp_params_bytes(size_t sps_len, size_t pps_len,
                                         size_t *out);

/* One unmarked or marked single NAL unit packet (SPS, PPS, small NALs). */
[[nodiscard]] bool v380_rtp_put_single(v380_rtp_buf *out, v380_rtp_stream *s,
                                       const uint8_t *nal, size_t nal_len,
                                       bool marker);

/* One PCMA packet: exactly V380_AUDIO_PACKET_BYTES payload bytes, no
 * marker (docs/PROTOCOL.md section 8.3). s->timestamp goes on the wire as
 * it is, so the caller sets it per packet. */
[[nodiscard]] bool v380_rtp_put_pcma(v380_rtp_buf *out, v380_rtp_stream *s,
                                     const uint8_t *pcm, size_t len);

/* Packet-by-packet cursor over one Annex-B access unit. */
typedef struct {
    const uint8_t *au;
    size_t len;
    size_t pos; /* scan position (next start code) */
    const uint8_t *nal;
    size_t nal_len; /* bytes of the current NAL unit */
    size_t nal_off; /* bytes of it already emitted */
    bool nal_last;  /* it is the last NAL unit of the access unit */
} v380_rtp_enc;

typedef enum {
    V380_RTP_STEP_PACKET = 0, /* one packet was written to out */
    V380_RTP_STEP_DONE,       /* the access unit is complete */
    V380_RTP_STEP_BAD         /* not Annex-B, or out cannot hold a packet */
} v380_rtp_step;

void v380_rtp_enc_init(v380_rtp_enc *enc, const uint8_t *au, size_t len);

/* Writes the next packet of the access unit to out, which must offer
 * V380_RTP_WIRE_MAX contiguous bytes, and advances s->seq. Single NAL
 * unit packets are used up to the MTU and FU-A fragments beyond it; the
 * marker bit is set on the last packet of the unit. au must have passed
 * v380_frame_h264_parse. */
v380_rtp_step v380_rtp_next(v380_rtp_enc *enc, v380_rtp_buf *out,
                            v380_rtp_stream *s);

/* RTCP sender report on the RTCP channel; ntp_ms is wall-clock
 * milliseconds since the Unix epoch and rtp_ts the matching media time. */
[[nodiscard]] bool v380_rtp_rtcp_sr(v380_rtp_buf *out, uint32_t ssrc,
                                    uint8_t channel, uint64_t ntp_ms,
                                    uint32_t rtp_ts, uint32_t packets,
                                    uint32_t octets);

/* RTCP BYE on the RTCP channel, sent when a session ends. */
[[nodiscard]] bool v380_rtp_rtcp_bye(v380_rtp_buf *out, uint32_t ssrc,
                                     uint8_t channel);

#endif /* V380_RTP_H */
