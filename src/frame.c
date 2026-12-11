/* SPDX-License-Identifier: GPL-2.0-only */

/* Video frame layer (PLAN.md sections 8 and 10, docs/PROTOCOL.md section 7):
 * incremental fragment assembly, the media header, media-header skip,
 * strided decryption, H.264 Annex-B validation, and the SPS/PPS/keyframe
 * cache. All state is caller-owned and fixed; no allocation, no I/O. */

#include "v380/frame.h"

#include "v380/assert.h"
#include "v380/endian.h"

#include <string.h>

v380_frame_kind v380_frame_kind_of(uint8_t type)
{
    switch (type) {
    case V380_FRAME_TYPE_I:
    case V380_FRAME_TYPE_P:
        return V380_FRAME_KIND_VIDEO;
    case V380_FRAME_TYPE_AUDIO:
        return V380_FRAME_KIND_AUDIO;
    case V380_FRAME_TYPE_AUDIO_LEGACY:
        return V380_FRAME_KIND_AUDIO_LEGACY;
    case 0x18u:
    case 0x28u:
    case 0x29u:
    case 0x5cu:
        /* H.265 or another video codec on some firmware. */
        return V380_FRAME_KIND_VIDEO_OTHER;
    default:
        /* 0x5b and unknown types are control traffic: consumed, discarded. */
        return V380_FRAME_KIND_CONTROL;
    }
}

v380_frame_err v380_frame_media_header(const uint8_t *buf, size_t len,
                                       v380_media_header *out)
{
    if (!V380_ASSERT((buf != NULL) || (len == 0u)) ||
        !V380_ASSERT(out != NULL)) {
        return V380_FRAME_E_PARAM;
    }
    (void)memset(out, 0, sizeof(*out));
    if (len < (size_t)V380_FRAME_MEDIA_HEADER_SIZE) {
        return V380_FRAME_E_MALFORMED;
    }
    out->frame_id = v380_rd_le32(buf);
    out->media_type = v380_rd_le16(buf + 4u);
    out->rate_hint = v380_rd_le16(buf + 6u);
    out->timestamp_ms = v380_rd_le64(buf + 8u);
    return V380_FRAME_OK;
}

/* True when the fragment header fields describe a reachable fragment. */
static bool fields_valid(uint16_t total, uint16_t current)
{
    return (total >= 1u) && (total <= (uint16_t)V380_FRAME_MAX_FRAGMENTS) &&
           (current < total);
}

/* Effective assembly capacity: the caller's cap limited by the protocol
 * bound (PLAN.md section 13.3). */
static size_t effective_cap(const v380_frame_parser *p)
{
    if (!V380_ASSERT(p != NULL)) {
        return 0;
    }
    size_t cap = p->cap;
    return (cap > (size_t)V380_FRAME_MAX_SIZE) ? (size_t)V380_FRAME_MAX_SIZE
                                               : cap;
}

/* True when add more bytes still fit the assembly buffer. */
static bool frame_fits(const v380_frame_parser *p, size_t add)
{
    if (!V380_ASSERT(p != NULL)) {
        return false;
    }
    size_t cap = effective_cap(p);
    if (!V380_ASSERT(p->len <= cap)) {
        return false;
    }
    return add <= (cap - p->len);
}

/* Drops any partial frame, header, or skip state; counters and the buffer
 * binding are preserved. */
static void drop_partial(v380_frame_parser *p)
{
    if (!V380_ASSERT(p != NULL)) {
        return;
    }
    p->len = 0;
    p->total = 0;
    p->next = 0;
    p->type = 0;
    p->channel = 0;
    p->active = false;
    p->discarding = false;
    p->payload_left = 0;
    p->hdr_len = 0;
}

/* Starts assembling a frame from an accepted first fragment. */
static void begin_frame(v380_frame_parser *p, uint16_t total, uint16_t current,
                        uint8_t type, uint8_t channel, uint16_t payload,
                        uint64_t now_ms)
{
    if (!V380_ASSERT(p != NULL) || !V380_ASSERT(current == 0u)) {
        return;
    }
    drop_partial(p);
    p->active = true;
    p->total = total;
    p->next = (uint16_t)(current + 1u);
    p->type = type;
    p->channel = channel;
    p->payload_left = payload;
    p->started_ms = now_ms;
}

/* Skips the payload of a rejected fragment by its declared length, then
 * resynchronizes on the next header. */
static void skip_fragment(v380_frame_parser *p, uint16_t payload,
                          uint64_t now_ms)
{
    if (!V380_ASSERT(p != NULL)) {
        return;
    }
    drop_partial(p);
    if (payload > 0u) {
        p->discarding = true;
        p->payload_left = payload;
        p->started_ms = now_ms;
    }
}

/* Drops an incomplete frame/header that outlived the 2 s assembly timeout
 * (docs/PROTOCOL.md section 11). */
static void expire_partial(v380_frame_parser *p, uint64_t now_ms)
{
    if (!V380_ASSERT(p != NULL)) {
        return;
    }
    bool partial = p->active || (p->hdr_len > 0u) || p->discarding;
    if (!partial) {
        return;
    }
    if (now_ms < p->started_ms) {
        p->started_ms = now_ms; /* monotonic clock went backwards */
        return;
    }
    if ((now_ms - p->started_ms) <= (uint64_t)V380_FRAME_TIMEOUT_MS) {
        return;
    }
    if (p->active) {
        p->timed_out++;
    }
    drop_partial(p);
}

/* Publishes the assembled frame and resets the parser for the next one. */
static v380_frame_err frame_complete(v380_frame_parser *p, size_t pos,
                                     size_t *used, v380_frame *out)
{
    if (!V380_ASSERT(p != NULL) || !V380_ASSERT(used != NULL) ||
        !V380_ASSERT(out != NULL)) {
        return V380_FRAME_E_PARAM;
    }
    out->data = p->buf;
    out->len = p->len;
    out->type = p->type;
    out->channel = p->channel;
    out->fragments = p->total;
    p->completed++;
    drop_partial(p);
    *used = pos;
    return V380_FRAME_OK;
}

/* Scans bytes 1..11 of an unparsable 12-byte candidate header for the next
 * 0x7f so a stray magic byte inside control/garbage data cannot swallow a
 * real header that began within 11 bytes of it (docs/PROTOCOL.md 7.1). */
static void resync_rejected_header(v380_frame_parser *p,
                                   const uint8_t hdr[V380_FRAME_HEADER_SIZE],
                                   uint64_t now_ms)
{
    if (!V380_ASSERT(p != NULL) || !V380_ASSERT(hdr != NULL)) {
        return;
    }
    const uint8_t *next = memchr(hdr + 1u, V380_FRAME_MAGIC,
                                 (size_t)V380_FRAME_HEADER_SIZE - 1u);
    if (next == NULL) {
        return;
    }
    size_t off = (size_t)(next - hdr);
    size_t rem = (size_t)V380_FRAME_HEADER_SIZE - off;
    (void)memcpy(p->hdr, next, rem);
    p->hdr_len = (uint8_t)rem;
    p->started_ms = now_ms;
}

/* Applies one fully staged 12-byte header: continues the active frame,
 * starts a new one, or skips the fragment. Returns true when the frame is
 * complete right away (the final fragment carried no payload). */
static bool accept_header(v380_frame_parser *p, uint64_t now_ms)
{
    if (!V380_ASSERT(p != NULL) ||
        !V380_ASSERT(p->hdr_len == (uint8_t)V380_FRAME_HEADER_SIZE)) {
        return false;
    }
    uint16_t total = v380_rd_le16(p->hdr + 3u);
    uint16_t current = v380_rd_le16(p->hdr + 5u);
    uint16_t payload = v380_rd_le16(p->hdr + 7u);
    uint8_t type = p->hdr[1u];
    uint8_t channel = p->hdr[2u];
    p->hdr_len = 0;
    if (!fields_valid(total, current)) {
        uint8_t saved[V380_FRAME_HEADER_SIZE];
        (void)memcpy(saved, p->hdr, sizeof(saved));
        p->malformed++;
        drop_partial(p);
        resync_rejected_header(p, saved, now_ms);
        return false;
    }
    bool continuation = p->active && (total == p->total) &&
                        (current == p->next) && (type == p->type) &&
                        (channel == p->channel);
    if (p->active && !continuation) {
        p->malformed++; /* lost the previous frame mid-assembly */
        drop_partial(p);
    }
    if (!continuation && (current != 0u)) {
        p->malformed++; /* fragment without its frame start */
        skip_fragment(p, payload, now_ms);
        return false;
    }
    if (!frame_fits(p, (size_t)payload)) {
        p->oversize++;
        skip_fragment(p, payload, now_ms);
        return false;
    }
    if (!continuation) {
        begin_frame(p, total, current, type, channel, payload, now_ms);
    } else {
        p->next = (uint16_t)(current + 1u);
        p->payload_left = payload;
    }
    return !p->discarding && (p->payload_left == 0u) && (p->next == p->total);
}

void v380_frame_parser_init(v380_frame_parser *p, uint8_t *buf, size_t cap)
{
    if (!V380_ASSERT(p != NULL) || !V380_ASSERT(buf != NULL) ||
        !V380_ASSERT(cap > 0)) {
        return;
    }
    (void)memset(p, 0, sizeof(*p));
    p->buf = buf;
    p->cap =
        (cap > (size_t)V380_FRAME_MAX_SIZE) ? (size_t)V380_FRAME_MAX_SIZE : cap;
}

void v380_frame_parser_reset(v380_frame_parser *p)
{
    if (!V380_ASSERT(p != NULL) || !V380_ASSERT(p->buf != NULL)) {
        return;
    }
    drop_partial(p);
}

/* Consumes the current fragment's payload (or skips it). Returns true when
 * the frame completes. */
static bool consume_payload(v380_frame_parser *p, const uint8_t *data,
                            size_t len, size_t *pos, uint64_t now_ms,
                            v380_frame_err *err)
{
    if (!V380_ASSERT(p != NULL) || !V380_ASSERT(data != NULL) ||
        !V380_ASSERT(pos != NULL) || !V380_ASSERT(err != NULL)) {
        return false;
    }
    size_t take = len - *pos;
    if (take > (size_t)p->payload_left) {
        take = (size_t)p->payload_left;
    }
    if (!p->discarding) {
        if (!V380_ASSERT(p->len + take <= effective_cap(p))) {
            *err = V380_FRAME_E_PARAM;
            return false;
        }
        (void)memcpy(p->buf + p->len, data + *pos, take);
        p->len += take;
    }
    p->payload_left = (uint16_t)((size_t)p->payload_left - take);
    *pos += take;
    if (p->payload_left > 0u) {
        return false;
    }
    if (p->discarding) {
        p->discarding = false; /* skip done; scan for the next header */
        p->started_ms = now_ms;
        return false;
    }
    return p->next == p->total;
}

/* Stages the next 12-byte header, scanning for the 0x7f magic first, and
 * applies it through accept_header(). Returns true when the frame is
 * complete right away (the final fragment carried no payload). */
static bool stage_header(v380_frame_parser *p, const uint8_t *data, size_t len,
                         size_t *pos, uint64_t now_ms)
{
    if (!V380_ASSERT(p != NULL) || !V380_ASSERT(data != NULL) ||
        !V380_ASSERT(pos != NULL) || !V380_ASSERT(*pos < len)) {
        return false;
    }
    if (p->hdr_len == 0u) {
        if (!p->active && !p->discarding) {
            p->started_ms = now_ms;
        }
        const uint8_t *magic =
            memchr(data + *pos, V380_FRAME_MAGIC, len - *pos);
        if (magic == NULL) {
            if (p->active) {
                p->malformed++;
                drop_partial(p);
            }
            *pos = len;
            return false;
        }
        size_t skip = (size_t)(magic - (data + *pos));
        if (skip > 0u) {
            p->malformed++; /* garbage where a header was expected */
            drop_partial(p);
            *pos += skip;
        }
    }
    size_t take = (size_t)V380_FRAME_HEADER_SIZE - (size_t)p->hdr_len;
    if (take > (len - *pos)) {
        take = len - *pos;
    }
    (void)memcpy(p->hdr + p->hdr_len, data + *pos, take);
    p->hdr_len = (uint8_t)((size_t)p->hdr_len + take);
    *pos += take;
    return (p->hdr_len == (uint8_t)V380_FRAME_HEADER_SIZE) &&
           accept_header(p, now_ms);
}

v380_frame_err v380_frame_feed(v380_frame_parser *p, const uint8_t *data,
                               size_t len, uint64_t now_ms, size_t *used,
                               v380_frame *out)
{
    if (!V380_ASSERT(p != NULL) || !V380_ASSERT(data != NULL) ||
        !V380_ASSERT(used != NULL) || !V380_ASSERT(out != NULL) ||
        !V380_ASSERT(len <= (size_t)V380_FRAME_FEED_MAX)) {
        return V380_FRAME_E_PARAM;
    }
    *used = 0;
    (void)memset(out, 0, sizeof(*out));
    expire_partial(p, now_ms);
    size_t pos = 0;
    /* Each iteration consumes at least one byte or returns, so the loop is
     * bounded by len; the explicit step cap proves it statically (rule 2). */
    for (size_t step = 0; (pos < len) && (step < len); step++) {
        if (p->payload_left > 0u) {
            v380_frame_err err = V380_FRAME_OK;
            if (consume_payload(p, data, len, &pos, now_ms, &err)) {
                return frame_complete(p, pos, used, out);
            }
            if (err != V380_FRAME_OK) {
                return err;
            }
            continue;
        }
        if (stage_header(p, data, len, &pos, now_ms)) {
            return frame_complete(p, pos, used, out);
        }
    }
    if (!V380_ASSERT(pos == len)) {
        return V380_FRAME_E_PARAM;
    }
    *used = pos;
    return V380_FRAME_NEED_MORE;
}

v380_frame_err v380_frame_decrypt(v380_crypto_ecb *ecb, uint8_t *data,
                                  size_t len)
{
    if (!V380_ASSERT(ecb != NULL) || !V380_ASSERT(data != NULL) ||
        !V380_ASSERT(len <= (size_t)V380_FRAME_MAX_SIZE)) {
        return V380_FRAME_E_PARAM;
    }
    if (len <= (size_t)V380_FRAME_MEDIA_HEADER_SIZE) {
        return V380_FRAME_E_MALFORMED;
    }
    size_t payload = len - (size_t)V380_FRAME_MEDIA_HEADER_SIZE;
    if (v380_crypto_ecb_decrypt_strided(ecb,
                                        data + V380_FRAME_MEDIA_HEADER_SIZE,
                                        payload) != V380_CRYPTO_OK) {
        return V380_FRAME_E_CRYPTO;
    }
    return V380_FRAME_OK;
}

/* Length of an Annex-B start code at the buffer start (two or more zeros
 * followed by 0x01), or 0 when the bytes are not a start code. */
static size_t start_code_len(const uint8_t *p, size_t len)
{
    size_t zeros = 0;
    while ((zeros < len) && (p[zeros] == 0u)) {
        zeros++;
    }
    if ((zeros < 2u) || (zeros >= len) || (p[zeros] != 1u)) {
        return 0;
    }
    return zeros + 1u;
}

/* Offset of the next 00 00 01 sequence, or len when there is none. */
static size_t find_start_code(const uint8_t *p, size_t len)
{
    for (size_t i = 0; (i + 3u) <= len; i++) {
        if ((p[i] == 0u) && (p[i + 1u] == 0u) && (p[i + 2u] == 1u)) {
            return i;
        }
    }
    return len;
}

/* Records one NAL unit in *info; returns false for invalid NAL headers.
 * A zero-length unit is malformed input from the camera, not a programming
 * error, so it must not raise an assertion (which would bypass the
 * rate-limited frame-drop logging). */
static bool record_nal(v380_h264_info *info, const uint8_t *nal, size_t len)
{
    if (!V380_ASSERT(info != NULL) || !V380_ASSERT(nal != NULL) ||
        (len == 0u)) {
        return false;
    }
    uint8_t header = nal[0];
    if ((header & 0x80u) != 0u) {
        return false; /* forbidden_zero_bit */
    }
    uint8_t type = (uint8_t)(header & 0x1fu);
    if (type == 0u) {
        return false; /* unspecified NAL unit type */
    }
    if (type == V380_H264_NAL_SPS) {
        info->has_sps = true;
        info->sps = nal;
        info->sps_len = len;
    } else if (type == V380_H264_NAL_PPS) {
        info->has_pps = true;
        info->pps = nal;
        info->pps_len = len;
    } else if (type == V380_H264_NAL_IDR) {
        info->has_idr = true;
        info->idr_count++;
    }
    info->nal_count++;
    return true;
}

v380_frame_err v380_frame_h264_parse(const uint8_t *buf, size_t len,
                                     v380_h264_info *info)
{
    if (!V380_ASSERT(buf != NULL) || !V380_ASSERT(info != NULL)) {
        return V380_FRAME_E_PARAM;
    }
    (void)memset(info, 0, sizeof(*info));
    size_t off = 0;
    for (uint32_t nal = 0; off < len; nal++) {
        if (!V380_ASSERT(nal < V380_H264_MAX_NALS)) {
            return V380_FRAME_E_MALFORMED;
        }
        size_t sc = start_code_len(buf + off, len - off);
        if ((sc == 0u) || (sc >= (len - off))) {
            return V380_FRAME_E_MALFORMED; /* no start code or no NAL */
        }
        off += sc;
        size_t next = find_start_code(buf + off, len - off);
        size_t nal_len = next;
        /* Bytes of a longer start code and trailing_zero_8bits are not
         * part of the NAL unit. */
        while ((nal_len > 0u) && (buf[off + nal_len - 1u] == 0u)) {
            nal_len--;
        }
        if (!record_nal(info, buf + off, nal_len)) {
            return V380_FRAME_E_MALFORMED;
        }
        off += next;
    }
    return (info->nal_count > 0u) ? V380_FRAME_OK : V380_FRAME_E_MALFORMED;
}

bool v380_frame_looks_h265(const uint8_t *buf, size_t len)
{
    if (!V380_ASSERT((buf != NULL) || (len == 0u))) {
        return false;
    }
    bool vps = false;
    bool sps = false;
    bool pps = false;
    size_t off = 0;
    for (uint32_t nal = 0; (off < len) && (nal < V380_H264_MAX_NALS); nal++) {
        size_t sc = start_code_len(buf + off, len - off);
        if ((sc == 0u) || (sc >= (len - off))) {
            return false; /* not Annex-B or a start code without a NAL */
        }
        off += sc;
        size_t next = find_start_code(buf + off, len - off);
        if (next == 0u) {
            return false; /* an empty NAL unit is not a codec header */
        }
        size_t nal_len = next;
        while ((nal_len > 0u) && (buf[off + nal_len - 1u] == 0u)) {
            nal_len--;
        }
        if (nal_len >= 2u) {
            /* Explicit unsigned promotion keeps the bitwise tests clear
             * of the signed-integer analyzer rule. */
            uint32_t b0 = buf[off];
            uint32_t b1 = buf[off + 1u];
            /* H.265 NAL header: forbidden bit, type 32..34 (VPS/SPS/PPS),
             * layer id 0, and a non-zero temporal_id_plus1. VPS (type 32)
             * cannot appear in valid H.264: its first byte would be type 0,
             * which H.264 rejects. */
            uint32_t type = (b0 >> 1u) & 0x3fu;
            if (((b0 & 0x80u) == 0u) && ((b0 & 0x01u) == 0u) &&
                ((b1 & 0x07u) != 0u) && ((b1 >> 3u) == 0u)) {
                if (type == 32u) {
                    vps = true;
                } else if (type == 33u) {
                    sps = true;
                } else if (type == 34u) {
                    pps = true;
                }
            }
        }
        off += next;
    }
    return vps || (sps && pps);
}

void v380_h264_cache_update(v380_h264_cache *cache, const v380_h264_info *info,
                            size_t frame_len, uint64_t now_ms)
{
    if (!V380_ASSERT(cache != NULL) || !V380_ASSERT(info != NULL) ||
        !V380_ASSERT(!info->has_sps || (info->sps != NULL)) ||
        !V380_ASSERT(!info->has_pps || (info->pps != NULL)) ||
        !V380_ASSERT(cache->sps_len <= (size_t)V380_H264_SPS_MAX) ||
        !V380_ASSERT(cache->pps_len <= (size_t)V380_H264_PPS_MAX)) {
        return;
    }
    if (info->has_sps && (info->sps_len >= 4u) &&
        (info->sps_len <= (size_t)V380_H264_SPS_MAX)) {
        (void)memcpy(cache->sps, info->sps, info->sps_len);
        cache->sps_len = info->sps_len;
        cache->profile_level_id = ((uint32_t)info->sps[1u] << 16u) |
                                  ((uint32_t)info->sps[2u] << 8u) |
                                  (uint32_t)info->sps[3u];
    }
    if (info->has_pps && (info->pps_len > 0u) &&
        (info->pps_len <= (size_t)V380_H264_PPS_MAX)) {
        (void)memcpy(cache->pps, info->pps, info->pps_len);
        cache->pps_len = info->pps_len;
    }
    cache->valid = (cache->sps_len > 0u) && (cache->pps_len > 0u);
    if (info->has_idr) {
        cache->keyframes++;
        cache->last_keyframe_ms = now_ms;
        cache->last_keyframe_bytes = frame_len;
    }
}
