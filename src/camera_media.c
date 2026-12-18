/* SPDX-License-Identifier: GPL-2.0-only */

/* Split from camera.c; see camera_internal.h. */

#include "camera_internal.h"

static void frame_dropped(v380_camera *cam, v380_camera_stream *st,
                          const char *reason, bool count_video);
static void publish_video(v380_camera *cam, v380_camera_stream *st,
                          const v380_frame *fr, const v380_h264_info *info,
                          uint64_t now_ms);
static void handle_video_frame(v380_camera *cam, v380_camera_stream *st,
                               const v380_frame *fr, uint64_t now_ms);
static void audio_dropped(v380_camera *cam, v380_camera_stream *st,
                          const char *reason);
static void handle_audio_frame(v380_camera *cam, v380_camera_stream *st,
                               const v380_frame *fr);
static void unsupported_frame(v380_camera *cam, v380_camera_stream *st,
                              uint8_t type, v380_frame_kind kind);
static void handle_stream_frame(v380_camera *cam, v380_camera_stream *st,
                                const v380_frame *fr, uint64_t now_ms);
static void parse_stream_rx(v380_camera *cam, v380_camera_stream *st,
                            uint64_t now_ms);
static void drain_stream(v380_camera *cam, v380_camera_stream *st,
                         v380_loop *loop);

/* Media payloads are encrypted only for firmware version > 30; version 30 and
 * older send plaintext (docs/PROTOCOL.md section 7.3). */
bool media_encrypted(const v380_camera_stream *st)
{
    return st->device_version > (uint8_t)V380_AUTH_PLAINTEXT_VERSION_MAX;
}

/* Logs the first frame drop of a streaming session; further drops are
 * counted only, to keep a broken camera from flooding the log. count_video
 * distinguishes video-pipeline drops from fragment parser drops (already
 * counted on st->parser). */
static void frame_dropped(v380_camera *cam, v380_camera_stream *st,
                          const char *reason, bool count_video)
{
    if (count_video) {
        st->stats.video_dropped++;
    }
    if (st->frame_error_logged) {
        return;
    }
    st->frame_error_logged = true;
    v380_log(V380_LOG_WARN, V380_CAM_COMPONENT, "frame_dropped",
             "camera=%s stream=%s reason=%s", cam->cfg->name, quality_name(st),
             reason);
}

/* Caches the parameter sets, then hands a validated access unit to the
 * frame bus: the RTSP subscribers of this stream (no-op without a running
 * service). The unit is published whole or dropped at each client; the
 * buffer is reused by the next frame afterwards. */
static void publish_video(v380_camera *cam, v380_camera_stream *st,
                          const v380_frame *fr, const v380_h264_info *info,
                          uint64_t now_ms)
{
    if (fr->data == NULL) {
        return;
    }
    const uint8_t *au = fr->data + V380_FRAME_MEDIA_HEADER_SIZE;
    size_t au_len = fr->len - V380_FRAME_MEDIA_HEADER_SIZE;
    bool was_valid = st->h264.valid;
    v380_h264_cache_update(&st->h264, info, fr->len, now_ms);
    st->stats.video_frames++;
    if (!was_valid && st->h264.valid) {
        v380_log(V380_LOG_INFO, V380_CAM_COMPONENT, "h264_ready",
                 "camera=%s stream=%s profile_level_id=0x%06x sps_len=%zu "
                 "pps_len=%zu",
                 cam->cfg->name, quality_name(st),
                 (unsigned)st->h264.profile_level_id, st->h264.sps_len,
                 st->h264.pps_len);
    }
    if (st->stats.video_frames == 1u) {
        v380_log(V380_LOG_DEBUG, V380_CAM_COMPONENT, "frame_first",
                 "camera=%s stream=%s type=%u bytes=%zu nals=%u "
                 "media_ts_ms=%llu",
                 cam->cfg->name, quality_name(st), fr->type, fr->len,
                 (unsigned)info->nal_count,
                 (unsigned long long)st->video_ts_ms);
    }
    cam->sink->publish_frame(cam->index, (v380_stream_kind)st->quality, au,
                             au_len, info, fr->type == V380_FRAME_TYPE_I,
                             st->video_ts_ms);
}

/* Processes one assembled video frame: skip the media header, decrypt with
 * the 64/80-byte stride when device_version > 30, validate H.264 Annex-B, and
 * update the SPS/PPS cache. The camera timestamp of the media header places
 * the unit on the stream's RTP timeline (docs/PROTOCOL.md section 7.2). */
static void handle_video_frame(v380_camera *cam, v380_camera_stream *st,
                               const v380_frame *fr, uint64_t now_ms)
{
    if (fr->len <= V380_FRAME_MEDIA_HEADER_SIZE) {
        frame_dropped(cam, st, "media_short", true);
        return;
    }
    if (media_encrypted(st)) {
        v380_frame_err drc =
            v380_frame_decrypt(st->media_ecb, fr->data, fr->len);
        if (drc != V380_FRAME_OK) {
            frame_dropped(
                cam, st,
                (drc == V380_FRAME_E_CRYPTO) ? "decrypt" : "media_short", true);
            return;
        }
    }
    /* The access unit starts after the 16-byte media header, which the
     * strided decryption left untouched at the front of the buffer. */
    const uint8_t *au = fr->data + V380_FRAME_MEDIA_HEADER_SIZE;
    size_t au_len = fr->len - V380_FRAME_MEDIA_HEADER_SIZE;
    /* Check for H.265 before H.264 validation: some H.265 parameter-set
     * headers look like valid H.264 NAL types and must not be published.
     * Once the codec is identified, the rest of the session is dropped
     * without rescanning every frame. */
    if (st->h265_detected) {
        st->stats.codec_unsupported++;
        return;
    }
    if (v380_frame_looks_h265(au, au_len)) {
        st->h265_detected = true;
        st->stats.codec_unsupported++;
        v380_log(V380_LOG_ERROR, V380_CAM_COMPONENT, "codec_unsupported",
                 "camera=%s stream=%s codec=h265", cam->cfg->name,
                 quality_name(st));
        return;
    }
    v380_h264_info info;
    v380_frame_err rc = v380_frame_h264_parse(au, au_len, &info);
    if (rc != V380_FRAME_OK) {
        frame_dropped(cam, st, "h264", true);
        return;
    }
    v380_media_header header;
    rc = v380_frame_media_header(fr->data, fr->len, &header);
    if (rc != V380_FRAME_OK) {
        frame_dropped(cam, st, "media_header", true);
        return;
    }
    st->video_ts_ms = header.timestamp_ms;
    st->video_frame_id = header.frame_id;
    publish_video(cam, st, fr, &info, now_ms);
}

/* Logs the first audio drop of a streaming session and counts every one:
 * audio is best-effort and never affects video (docs/PROTOCOL.md 8.3). */
static void audio_dropped(v380_camera *cam, v380_camera_stream *st,
                          const char *reason)
{
    st->stats.audio_dropped++;
    if (st->audio_error_logged) {
        return;
    }
    st->audio_error_logged = true;
    v380_log(V380_LOG_WARN, V380_CAM_COMPONENT, "audio_dropped",
             "camera=%s stream=%s reason=%s", cam->cfg->name, quality_name(st),
             reason);
}

/* Processes one assembled type-0x1a frame: a contiguous AES run behind the
 * media header (when device_version > 30), then the frame bus to the RTSP
 * subscribers. */
static void handle_audio_frame(v380_camera *cam, v380_camera_stream *st,
                               const v380_frame *fr)
{
    v380_audio_frame audio;
    v380_audio_err rc =
        media_encrypted(st)
            ? v380_audio_decode(st->media_ecb, fr->data, fr->len, &audio)
            : v380_audio_decode_plain(fr->data, fr->len, &audio);
    if (rc != V380_AUDIO_OK) {
        const char *reason = (rc == V380_AUDIO_E_OVERSIZE) ? "oversize"
                             : (rc == V380_AUDIO_E_CRYPTO) ? "decrypt"
                                                           : "malformed";
        audio_dropped(cam, st, reason);
        return;
    }
    st->stats.audio_frames++;
    st->audio_ts_ms = audio.header.timestamp_ms;
    st->audio_frame_id = audio.header.frame_id;
    if (st->stats.audio_frames == 1u) {
        v380_log(V380_LOG_INFO, V380_CAM_COMPONENT, "audio_ready",
                 "camera=%s stream=%s bytes=%zu packets=%zu media_ts_ms=%llu",
                 cam->cfg->name, quality_name(st),
                 audio.packets * V380_AUDIO_PACKET_BYTES, audio.packets,
                 (unsigned long long)st->audio_ts_ms);
    }
    cam->sink->publish_audio(cam->index, (v380_stream_kind)st->quality,
                             audio.data, audio.packets,
                             audio.header.timestamp_ms);
}

/* A frame type this service cannot decode: the legacy 0x16 audio variant
 * and video that is not H.264 (docs/PROTOCOL.md sections 7.1 and 8.4). The
 * frame is counted and dropped; video continues. Each kind is logged once
 * per streaming session, and a camera that sends the 0x16 variant is no
 * longer offered an audio track. */
static void unsupported_frame(v380_camera *cam, v380_camera_stream *st,
                              uint8_t type, v380_frame_kind kind)
{
    if (kind != V380_FRAME_KIND_VIDEO_OTHER &&
        kind != V380_FRAME_KIND_AUDIO_LEGACY) {
        return; /* control traffic is not an error */
    }
    bool legacy = (kind == V380_FRAME_KIND_AUDIO_LEGACY);
    if (legacy) {
        st->stats.audio_unsupported++;
    } else {
        st->stats.codec_unsupported++;
    }
    bool logged = legacy ? st->legacy_audio_logged : st->other_video_logged;
    if (logged) {
        return;
    }
    if (legacy) {
        st->legacy_audio_logged = true;
        /* No decodable audio on this camera: keep it that way. */
        st->audio_unsupported = true;
        st->audio_enabled = false;
    } else {
        st->other_video_logged = true;
    }
    v380_log(V380_LOG_WARN, V380_CAM_COMPONENT,
             legacy ? "audio_unsupported" : "codec_unsupported",
             "camera=%s stream=%s type=0x%02x", cam->cfg->name,
             quality_name(st), type);
}

/* Processes one assembled frame by its outer type (docs/PROTOCOL.md 7.1):
 * audio goes to the audio layer, video through decryption and H.264
 * validation, and every other type is counted and dropped. */
static void handle_stream_frame(v380_camera *cam, v380_camera_stream *st,
                                const v380_frame *fr, uint64_t now_ms)
{
    v380_frame_kind kind = v380_frame_kind_of(fr->type);
    if (kind == V380_FRAME_KIND_AUDIO) {
        if (st->audio_enabled) {
            handle_audio_frame(cam, st, fr);
        } else {
            /* audio = off: the camera cannot be asked to stop, so the
             * frame is dropped here (docs/PROTOCOL.md section 5). */
            st->stats.other_frames++;
        }
        return;
    }
    if (kind == V380_FRAME_KIND_CONTROL) {
        st->stats.other_frames++; /* 0x5b and unknown types: discard */
        return;
    }
    if (kind != V380_FRAME_KIND_VIDEO) {
        st->stats.other_frames++; /* undecodable audio/video variants */
        unsupported_frame(cam, st, fr->type, kind);
        return;
    }
    handle_video_frame(cam, st, fr, now_ms);
}

/* Feeds one socket read-batch through the incremental frame parser. The
 * parser consumes at least one byte per iteration, so the loop is bounded
 * by the read size. */
static void parse_stream_rx(v380_camera *cam, v380_camera_stream *st,
                            uint64_t now_ms)
{
    uint64_t drops_before =
        st->parser.malformed + st->parser.oversize + st->parser.timed_out;
    size_t off = 0;
    for (size_t step = 0; (off < st->rx_len) && (step < V380_CAM_RX_SIZE) &&
                          (st->state == V380_CAM_STREAMING);
         step++) {
        v380_frame fr;
        size_t used = 0;
        v380_frame_err rc = v380_frame_feed(
            &st->parser, st->rx + off, st->rx_len - off, now_ms, &used, &fr);
        off += used;
        if (rc == V380_FRAME_OK) {
            handle_stream_frame(cam, st, &fr, now_ms);
        } else if (rc != V380_FRAME_NEED_MORE) {
            break; /* E_PARAM is a programming error, already asserted */
        }
        if (used == 0u) {
            break;
        }
    }
    if ((st->parser.malformed + st->parser.oversize + st->parser.timed_out) !=
        drops_before) {
        frame_dropped(cam, st, "fragment", false);
    }
}

/* STREAMING: drain the socket in bounded batches, assemble and decrypt
 * frames, and refresh the idle watchdog (or stop an expired on_demand
 * stream). */
static void drain_stream(v380_camera *cam, v380_camera_stream *st,
                         v380_loop *loop)
{
    bool progressed = false;
    for (int i = 0;
         (i < V380_CAM_MAX_READS_PER_WAKE) && (st->state == V380_CAM_STREAMING);
         i++) {
        st->rx_len = 0;
        v380_net_err rc =
            v380_net_read(st->fd, st->rx, sizeof(st->rx), &st->rx_len);
        if (rc == V380_NET_WOULD_BLOCK) {
            break;
        }
        if (rc != V380_NET_OK) {
            io_failed(cam, st, loop, rc);
            return;
        }
        progressed = true;
        parse_stream_rx(cam, st, monotonic_ms());
    }
    if (st->state != V380_CAM_STREAMING) {
        return;
    }
    uint64_t now = monotonic_ms();
    if (linger_expired(st, now)) {
        enter_idle(cam, st, loop, "no_subscribers");
        return;
    }
    if (progressed) {
        rearm_timer(cam, st, loop, stream_timeout_ms(st, now));
    }
}

/* RX stages: bounded drain loops until the stage response arrives. */
void on_readable(v380_camera *cam, v380_camera_stream *st, v380_loop *loop)
{
    switch (st->state) {
    case V380_CAM_AUTH_RX:
    case V380_CAM_PRELOGIN_RX:
        drain_fixed(cam, st, loop);
        break;
    case V380_CAM_MEDIA_RX:
        drain_media(cam, st, loop);
        break;
    case V380_CAM_STREAMING:
        drain_stream(cam, st, loop);
        break;
    default:
        if (!V380_ASSERT(false)) {
            enter_backoff(cam, st, loop, "state_error");
        }
        break;
    }
}

/* Media-socket writability while STREAMING: finish whichever 16-byte frame
 * already has bytes on the wire before starting the other writer; a due
 * audio-enable command precedes new PTZ frames, and a queued PTZ timer frame
 * is not delayed by an audio command still waiting for its 300 ms delay. */
void on_streaming_writable(v380_camera *cam, v380_camera_stream *st, size_t qi,
                           v380_loop *loop)
{
    if (ptz_frame_in_flight(cam, st)) {
        flush_ptz(cam, loop);
        return;
    }
    if (audio_cmd_in_flight(st) || audio_cmd_ready(st)) {
        flush_audio_cmd(cam, st, loop);
        return;
    }
    if (cam->ptz_stream == (int)qi) {
        flush_ptz(cam, loop);
    }
}
