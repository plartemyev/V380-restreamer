/* SPDX-License-Identifier: GPL-2.0-only */

/* Video frame layer (PLAN.md sections 8 step 6 and 10, docs/PROTOCOL.md
 * section 7): the 12-byte fragment header, ordered assembly into one frame
 * buffer, the 16-byte media header skip, strided 64/80-byte AES-128-ECB
 * decryption through the per-stream context, H.264 Annex-B validation, and
 * the SPS/PPS/keyframe cache used by RTSP clients.
 *
 * The fragment parser is incremental: fragments may arrive split across
 * arbitrary TCP reads. Fragments of one frame are ordered on TCP, so a
 * sequence mismatch is camera corruption; the parser drops the partial
 * frame and resynchronizes on the next 0x7f header. Media types other than
 * I/P fragments are assembled and reported by type; the caller decides what
 * to do with them (v380_frame_kind_of: audio, control, or unsupported).
 * All buffers are caller-owned and fixed; nothing allocates here. */

#ifndef V380_FRAME_H
#define V380_FRAME_H

#include "v380/crypto.h"

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#define V380_FRAME_MAGIC 0x7fu
#define V380_FRAME_HEADER_SIZE 12u
#define V380_FRAME_MEDIA_HEADER_SIZE 16u
#define V380_FRAME_MAX_FRAGMENTS 4096u
#define V380_FRAME_MAX_SIZE (8u * 1024u * 1024u)
/* Incomplete frames are dropped after two seconds (PROTOCOL.md section 11). */
#define V380_FRAME_TIMEOUT_MS 2000u
#define V380_FRAME_TYPE_I 0x00u
#define V380_FRAME_TYPE_P 0x01u
/* Audio of the tested v31 firmware: G.711 A-law behind the same media
 * header (docs/PROTOCOL.md section 8). */
#define V380_FRAME_TYPE_AUDIO 0x1au
/* Legacy audio variant of older firmware (reported ADPCM): logged as an
 * unsupported variant and dropped (docs/PROTOCOL.md section 8.4). */
#define V380_FRAME_TYPE_AUDIO_LEGACY 0x16u
/* One feed call is a single socket-read batch; cameras pass at most 64 KiB.
 * The cap keeps the internal scan statically bounded (rule 2). */
#define V380_FRAME_FEED_MAX (1024u * 1024u)

/* What an outer frame type means to this service (docs/PROTOCOL.md
 * section 7.1). */
typedef enum {
    V380_FRAME_KIND_VIDEO = 0,     /* 0x00 I-frame and 0x01 P-frame: H.264 */
    V380_FRAME_KIND_AUDIO,         /* 0x1a: PCMA (M5) */
    V380_FRAME_KIND_CONTROL,       /* 0x5b and unknown types: consume, discard */
    V380_FRAME_KIND_VIDEO_OTHER,   /* 0x18, 0x28, 0x29, 0x5c: video that is
                                     * not H.264 on some firmware */
    V380_FRAME_KIND_AUDIO_LEGACY   /* 0x16: audio this service cannot decode */
} v380_frame_kind;

/* Pure classification of the type byte: it selects the decoder, so the
 * camera module never feeds another type to the video path. */
v380_frame_kind v380_frame_kind_of(uint8_t type);

/* H.264 NAL unit types this layer recognizes (PLAN.md section 10.2). */
#define V380_H264_NAL_NON_IDR 1u
#define V380_H264_NAL_IDR 5u
#define V380_H264_NAL_SPS 7u
#define V380_H264_NAL_PPS 8u
/* A single access unit with more NAL units than this is treated as
 * malformed; real 720p frames carry a handful. */
#define V380_H264_MAX_NALS 4096u
/* SPS/PPS cache capacity: 720p parameter sets are tens of bytes. Larger
 * sets are not cached (the frame itself stays valid). */
#define V380_H264_SPS_MAX 128u
#define V380_H264_PPS_MAX 64u

typedef enum {
    V380_FRAME_OK = 0,      /* a complete frame is ready */
    V380_FRAME_NEED_MORE,   /* input consumed; no complete frame yet */
    V380_FRAME_E_PARAM,     /* invalid parameters (programming error) */
    V380_FRAME_E_MALFORMED, /* frame payload shorter than the media header */
    V380_FRAME_E_CRYPTO     /* media decryption failed */
} v380_frame_err;

typedef struct {
    uint8_t *buf;    /* caller-owned assembly buffer (never allocated here) */
    size_t cap;      /* usable bytes of buf, capped by V380_FRAME_MAX_SIZE */
    size_t len;      /* bytes assembled for the current frame */
    uint16_t total;  /* fragment count of the current frame */
    uint16_t next;   /* expected index of the next fragment */
    uint8_t type;    /* frame type of the first fragment */
    uint8_t channel; /* channel of the first fragment */
    bool active;     /* a frame is being assembled */
    bool discarding; /* skipping a rejected fragment's payload */
    uint16_t payload_left; /* payload bytes still expected for the fragment */
    uint64_t started_ms;   /* arrival time of the first fragment/header byte */
    uint8_t hdr[V380_FRAME_HEADER_SIZE]; /* partially received header */
    uint8_t hdr_len;
    /* Observability counters; cumulative for the life of the parser. */
    uint64_t completed;
    uint64_t malformed;
    uint64_t oversize;
    uint64_t timed_out;
} v380_frame_parser;

/* A completed frame. data points into the parser's assembly buffer and is
 * valid until the next v380_frame_feed() call; the caller may decrypt it in
 * place. */
typedef struct {
    uint8_t *data;
    size_t len;
    uint8_t type;
    uint8_t channel;
    uint16_t fragments;
} v380_frame;

/* Binds the parser to a caller-owned buffer. cap is clamped to
 * V380_FRAME_MAX_SIZE. */
void v380_frame_parser_init(v380_frame_parser *p, uint8_t *buf, size_t cap);

/* The 16-byte plaintext media header at the start of every assembled frame
 * (docs/PROTOCOL.md section 7.2). Audio and video share the frame-ID
 * counter and the millisecond clock. */
typedef struct {
    uint32_t frame_id;     /* one global counter shared by audio and video */
    uint16_t media_type;   /* mirrors the outer frame type */
    uint16_t rate_hint;    /* informational: video 16, audio 13..18 */
    uint64_t timestamp_ms; /* Unix epoch milliseconds, both tracks */
} v380_media_header;

/* Parses the media header at the start of buf (at least 16 bytes). The
 * camera timestamp is kept for A/V validation and the M9 timestamp
 * decision; RTP timestamps come from the service clock (PLAN.md 11.4). */
[[nodiscard]] v380_frame_err v380_frame_media_header(const uint8_t *buf,
                                                     size_t len,
                                                     v380_media_header *out);

/* Drops any partial frame/header but keeps the buffer and the counters. */
void v380_frame_parser_reset(v380_frame_parser *p);

/* Feeds one read-batch into the parser. now_ms is a monotonic clock in
 * milliseconds used for the 2 s incomplete-frame timeout. On V380_FRAME_OK,
 * *out describes the completed frame and *used is the number of input bytes
 * consumed up to its end; the caller invokes the parser again for the
 * remaining bytes. On V380_FRAME_NEED_MORE all bytes were consumed. Malformed
 * and oversized fragments are dropped internally (see the counters) and the
 * parser resynchronizes on the next 0x7f header. Every call consumes at
 * least one byte per iteration, so callers can loop until *used reaches the
 * remaining length. */
[[nodiscard]] v380_frame_err v380_frame_feed(v380_frame_parser *p,
                                             const uint8_t *data, size_t len,
                                             uint64_t now_ms, size_t *used,
                                             v380_frame *out);

/* Skips the 16-byte media header and applies the strided 64/80-byte
 * decryption in place (docs/PROTOCOL.md section 7). */
[[nodiscard]] v380_frame_err v380_frame_decrypt(v380_crypto_ecb *ecb,
                                                uint8_t *data, size_t len);

/* H.264 information extracted from one decrypted access unit. sps/pps point
 * into the validated buffer and reference the NAL unit including its
 * one-byte header, exactly as needed for SDP sprop-parameter-sets. */
typedef struct {
    const uint8_t *sps;
    size_t sps_len;
    const uint8_t *pps;
    size_t pps_len;
    uint32_t nal_count;
    uint32_t idr_count;
    bool has_sps;
    bool has_pps;
    bool has_idr;
} v380_h264_info;

/* Validates Annex-B framing: the buffer must start with a start code and
 * every NAL unit must be non-empty, with a clear forbidden bit and a
 * non-zero type. Fills *info with the counts and the last SPS/PPS seen. */
[[nodiscard]] v380_frame_err
v380_frame_h264_parse(const uint8_t *buf, size_t len, v380_h264_info *info);

/* True when the Annex-B buffer carries an H.265 parameter-set header: a
 * valid VPS, or both an SPS and a PPS (nal_unit_type 32..34, layer id 0,
 * temporal_id_plus1 non-zero). H.265 is not decoded in v1; the frame layer
 * uses this only to report the stream as unsupported instead of a generic
 * H.264 validation failure. A buffer of length 0 is not H.265. */
[[nodiscard]] bool v380_frame_looks_h265(const uint8_t *buf, size_t len);

/* SPS/PPS and keyframe metadata cache for late RTSP clients (PLAN.md
 * section 10.1). valid means both parameter sets were seen and fit. */
typedef struct {
    uint8_t sps[V380_H264_SPS_MAX];
    size_t sps_len;
    uint8_t pps[V380_H264_PPS_MAX];
    size_t pps_len;
    uint32_t profile_level_id; /* SPS bytes 1..3, 0 until known */
    bool valid;
    uint64_t keyframes;
    uint64_t last_keyframe_ms;
    size_t last_keyframe_bytes;
} v380_h264_cache;

/* Copies parameter sets from a parsed frame into the cache and updates the
 * keyframe metadata. Oversized parameter sets leave the cache unchanged. */
void v380_h264_cache_update(v380_h264_cache *cache, const v380_h264_info *info,
                            size_t frame_len, uint64_t now_ms);

#endif /* V380_FRAME_H */
