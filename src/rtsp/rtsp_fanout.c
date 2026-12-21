/* SPDX-License-Identifier: GPL-2.0-only */

/* Split from rtsp.c; see rtsp_internal.h. */

#include "rtsp_internal.h"

static bool append_single(v380_rtsp_server *rs, v380_rtsp_client *c,
                          v380_rtp_stream *s, const uint8_t *nal,
                          size_t nal_len, bool marker);
static bool append_au(v380_rtsp_server *rs, v380_rtsp_client *c,
                      const uint8_t *au, size_t len, v380_rtp_stream *s);
static enq_err enqueue_au(v380_rtsp_server *rs, v380_rtsp_client *c,
                          const uint8_t *au, size_t len,
                          const v380_h264_info *info, uint32_t ts);
static void drop_video_unit(v380_rtsp_server *rs, v380_rtsp_client *c,
                            v380_rtsp_track *t);
static void send_au(v380_rtsp_server *rs, uint32_t idx, v380_loop *loop,
                    const uint8_t *au, size_t len, const v380_h264_info *info,
                    bool key, uint32_t ts, uint64_t now);
static const char *adjust_name(v380_rtp_timeline_adjust adjust);
static void report_timeline(v380_rtsp_server *rs, uint32_t camera,
                            v380_stream_kind quality, v380_rtp_timeline *tl);
static void send_audio(v380_rtsp_server *rs, uint32_t idx, v380_loop *loop,
                       const uint8_t *pcm, size_t packets, uint32_t ts,
                       uint64_t now);

v380_rtsp_qdec v380_rtsp_queue_decision(uint64_t age_ms, bool keyframe)
{
    if (age_ms > (uint64_t)V380_RTSP_SLOW_CLIENT_MS) {
        return V380_RTSP_Q_SLOW;
    }
    if (!keyframe && age_ms > (uint64_t)V380_RTSP_QUEUE_STALE_MS) {
        return V380_RTSP_Q_DROP;
    }
    return V380_RTSP_Q_SEND;
}

/* One single NAL unit packet into the media queue. */
static bool append_single(v380_rtsp_server *rs, v380_rtsp_client *c,
                          v380_rtp_stream *s, const uint8_t *nal,
                          size_t nal_len, bool marker)
{
    uint8_t frame[V380_RTP_WIRE_MAX];
    v380_rtp_buf b = {frame, sizeof(frame), 0};
    return v380_rtp_put_single(&b, s, nal, nal_len, marker) &&
           media_append(rs, c, frame, b.len);
}

/* Appends the packets of one access unit to the media queue. */
static bool append_au(v380_rtsp_server *rs, v380_rtsp_client *c,
                      const uint8_t *au, size_t len, v380_rtp_stream *s)
{
    v380_rtp_enc enc;
    v380_rtp_enc_init(&enc, au, len);
    for (size_t packets = 0; packets <= len; packets++) {
        uint8_t frame[V380_RTP_WIRE_MAX];
        v380_rtp_buf b = {frame, sizeof(frame), 0};
        v380_rtp_step stp = v380_rtp_next(&enc, &b, s);
        if (stp == V380_RTP_STEP_DONE) {
            return true;
        }
        /* The space was reserved up front, so anything but a packet here
         * is a logic error; the caller resynchronizes the client. */
        if (stp != V380_RTP_STEP_PACKET || !media_append(rs, c, frame, b.len)) {
            return false;
        }
    }
    return false; /* unreachable: every packet carries at least one byte */
}

/* Queues one access unit, preceded by the cached SPS/PPS when this is
 * the client's keyframe and the unit carries no parameter sets. */
static enq_err enqueue_au(v380_rtsp_server *rs, v380_rtsp_client *c,
                          const uint8_t *au, size_t len,
                          const v380_h264_info *info, uint32_t ts)
{
    v380_rtsp_track *t = &c->track[V380_RTSP_TRACK_VIDEO];
    if (!V380_ASSERT(c->camera < V380_CONFIG_MAX_CAMERAS) ||
        !V380_ASSERT(c->quality < V380_STREAM_COUNT) ||
        !V380_ASSERT(t->set_up)) {
        return V380_RTSP_ENQ_BAD;
    }
    v380_stream_info si;
    v380_stream_info_get(&rs->cams[c->camera], c->quality, &si);
    bool params =
        !t->keyed && !(info->has_sps && info->has_pps) && si.h264_valid;
    size_t need = 0;
    size_t prefix = 0;
    if (!v380_rtp_au_bytes(au, len, &need) ||
        (params &&
         (!v380_rtp_params_bytes(si.h264.sps_len, si.h264.pps_len, &prefix) ||
          !v380_util_size_add(need, prefix, &need)))) {
        return V380_RTSP_ENQ_BAD;
    }
    enq_err hold = media_can_hold(rs, c, need);
    if (hold != V380_RTSP_ENQ_OK) {
        return hold;
    }
    uint32_t before = t->seq;
    v380_rtp_stream s = {t->ssrc, t->seq, ts, t->rtp_channel};
    bool ok = !params ||
              (append_single(rs, c, &s, si.h264.sps, si.h264.sps_len, false) &&
               append_single(rs, c, &s, si.h264.pps, si.h264.pps_len, false));
    ok = ok && append_au(rs, c, au, len, &s);
    uint32_t added = (uint32_t)(s.seq - before);
    t->packets += added;
    rs->stream_stats[c->camera][c->quality].video_packets += added;
    t->seq = s.seq;
    if (!ok) {
        t->keyed = false; /* a partial unit: restart at the next keyframe */
        return V380_RTSP_ENQ_BAD;
    }
    t->octets += len + (params ? si.h264.sps_len + si.h264.pps_len : 0u);
    t->keyed = true;
    return V380_RTSP_ENQ_OK;
}

/* Drops one video unit for a client: the track restarts at the next
 * keyframe because the dropped unit broke the decodable sequence. */
static void drop_video_unit(v380_rtsp_server *rs, v380_rtsp_client *c,
                            v380_rtsp_track *t)
{
    if (c->camera >= V380_CONFIG_MAX_CAMERAS ||
        c->quality >= V380_STREAM_COUNT) {
        return;
    }
    t->keyed = false;
    t->dropped++;
    rs->stream_stats[c->camera][c->quality].video_dropped++;
}

static void send_au(v380_rtsp_server *rs, uint32_t idx, v380_loop *loop,
                    const uint8_t *au, size_t len, const v380_h264_info *info,
                    bool key, uint32_t ts, uint64_t now)
{
    if (idx >= V380_RTSP_MAX_CLIENTS) {
        return;
    }
    v380_rtsp_client *c = &rs->clients[idx];
    v380_rtsp_track *t = &c->track[V380_RTSP_TRACK_VIDEO];
    if (!t->keyed && !key) {
        return; /* keyframe gating: never join mid-GOP */
    }
    uint64_t age = (c->q_bytes > 0u) ? (now - c->queued_since_ms) : 0u;
    v380_rtsp_qdec dec = v380_rtsp_queue_decision(age, key);
    if (dec == V380_RTSP_Q_DROP) {
        drop_video_unit(rs, c, t);
        return;
    }
    if (dec == V380_RTSP_Q_SLOW) {
        rs->stats.slow_clients++;
        v380_log(V380_LOG_WARN, V380_RTSP_COMPONENT, "client_slow",
                 "client=%u peer=%s camera=%s queued_ms=%llu", idx, c->peer_ip,
                 v380_camera_name(&rs->cams[c->camera]),
                 (unsigned long long)age);
        client_close(rs, idx, loop, "client_slow");
        return;
    }
    enq_err rc = enqueue_au(rs, c, au, len, info, ts);
    if (rc == V380_RTSP_ENQ_OK) {
        flush(rs, idx, loop);
        return;
    }
    if (rc == V380_RTSP_ENQ_NO_POOL || !key) {
        /* Pool pressure or a non-keyframe on a full queue loses the unit,
         * never the client: its session resumes at the next keyframe. */
        drop_video_unit(rs, c, t);
        return;
    }
    rs->stats.slow_clients++;
    v380_log(V380_LOG_WARN, V380_RTSP_COMPONENT, "queue_full",
             "client=%u peer=%s camera=%s bytes=%zu", idx, c->peer_ip,
             v380_camera_name(&rs->cams[c->camera]), len);
    client_close(rs, idx, loop, "queue_full");
}

/* Name of a timeline adjustment for the log. */
static const char *adjust_name(v380_rtp_timeline_adjust adjust)
{
    switch (adjust) {
    case V380_RTP_TL_ADJUST_PULL_DOWN:
        return "pull_down";
    case V380_RTP_TL_ADJUST_REANCHOR:
        return "reanchor";
    case V380_RTP_TL_ADJUST_STEP:
        return "step";
    case V380_RTP_TL_ADJUST_NONE:
        break;
    }
    return "none";
}

/* Logs what the timeline of a stream went through: the abandonment of its
 * capture clock once per camera session (the stream then carries
 * publish-clock timestamps until it reconnects), and every adjustment of the
 * anchor as it happens, which tells a capture clock that steps from a link
 * that changes. */
static void report_timeline(v380_rtsp_server *rs, uint32_t camera,
                            v380_stream_kind quality, v380_rtp_timeline *tl)
{
    if (camera >= rs->cam_count) {
        return;
    }
    if (tl->broken && !tl->reported) {
        tl->reported = true;
        v380_log(V380_LOG_WARN, V380_RTSP_COMPONENT, "capture_clock_unusable",
                 "camera=%s stream=%s timestamps=publish_clock",
                 v380_camera_name(&rs->cams[camera]),
                 v380_stream_name(quality));
    }
    if (tl->adjust == V380_RTP_TL_ADJUST_NONE) {
        return;
    }
    v380_log(V380_LOG_INFO, V380_RTSP_COMPONENT, "timeline_adjusted",
             "camera=%s stream=%s reason=%s by_ms=%lld",
             v380_camera_name(&rs->cams[camera]), v380_stream_name(quality),
             adjust_name(tl->adjust), (long long)(tl->adjust_us / 1000));
    tl->adjust = V380_RTP_TL_ADJUST_NONE;
}

void v380_rtsp_publish(v380_rtsp_server *rs, v380_loop *loop, uint32_t camera,
                       v380_stream_kind quality, const uint8_t *au, size_t len,
                       const v380_h264_info *info, bool key_hint,
                       uint64_t capture_ms)
{
    if (rs == NULL || loop == NULL || au == NULL || info == NULL ||
        camera >= V380_CONFIG_MAX_CAMERAS ||
        (quality != V380_STREAM_SD && quality != V380_STREAM_HD)) {
        return;
    }
    v380_rtp_timeline *tl = &rs->timeline[camera][quality];
    uint64_t us = now_us();
    uint32_t ts = v380_rtp_timeline_video(tl, capture_ms, us);
    report_timeline(rs, camera, quality, tl);
    bool key = info->has_idr || key_hint;
    for (uint32_t idx = 0; idx < V380_RTSP_MAX_CLIENTS; idx++) {
        v380_rtsp_client *c = &rs->clients[idx];
        if (!c->active) {
            continue;
        }
        if (c->wait_sdp) {
            /* Parameter sets just arrived: answer the pending DESCRIBE. */
            if ((c->sdp_camera == camera) && (c->sdp_quality == quality) &&
                info->has_sps && info->has_pps) {
                complete_describe(rs, idx, loop);
            }
            continue;
        }
        if (!c->bound || c->camera != camera || (size_t)quality != c->quality ||
            c->state != V380_RTSP_CS_PLAYING ||
            !c->track[V380_RTSP_TRACK_VIDEO].set_up) {
            continue;
        }
        send_au(rs, idx, loop, au, len, info, key, ts, us / 1000u);
    }
}

/* Queues the packets of one audio frame on a client's audio track, or
 * drops the whole frame when the queue cannot hold it. Audio counts as
 * non-keyframe traffic under backpressure (backpressure). */
static void send_audio(v380_rtsp_server *rs, uint32_t idx, v380_loop *loop,
                       const uint8_t *pcm, size_t packets, uint32_t ts,
                       uint64_t now)
{
    if (idx >= V380_RTSP_MAX_CLIENTS ||
        packets > (size_t)V380_RTSP_AUDIO_Q_PACKETS) {
        return;
    }
    v380_rtsp_client *c = &rs->clients[idx];
    v380_rtsp_track *t = &c->track[V380_RTSP_TRACK_AUDIO];
    uint64_t age = (c->q_bytes > 0u) ? (now - c->queued_since_ms) : 0u;
    v380_rtsp_qdec dec = v380_rtsp_queue_decision(age, false);
    if (dec == V380_RTSP_Q_DROP) {
        t->dropped++;
        rs->stream_stats[c->camera][c->quality].audio_dropped++;
        return;
    }
    if (dec == V380_RTSP_Q_SLOW) {
        rs->stats.slow_clients++;
        v380_log(V380_LOG_WARN, V380_RTSP_COMPONENT, "client_slow",
                 "client=%u peer=%s camera=%s queued_ms=%llu", idx, c->peer_ip,
                 v380_camera_name(&rs->cams[c->camera]),
                 (unsigned long long)age);
        client_close(rs, idx, loop, "client_slow");
        return;
    }
    if (packets > ((size_t)V380_RTSP_AUDIO_Q_PACKETS - c->audio_count)) {
        t->dropped++; /* the audio backlog is at its cap */
        rs->stream_stats[c->camera][c->quality].audio_dropped++;
        return;
    }
    uint32_t before = t->seq;
    v380_rtp_stream s = {t->ssrc, t->seq, ts, t->rtp_channel};
    uint32_t last_ts = ts;
    for (size_t i = 0; i < packets; i++) {
        uint8_t frame[V380_RTSP_AUDIO_FRAME_MAX];
        v380_rtp_buf b = {frame, sizeof(frame), 0};
        last_ts = ts + (uint32_t)i * (uint32_t)V380_AUDIO_PACKET_BYTES;
        s.timestamp = last_ts;
        if (!v380_rtp_put_pcma(&b, &s, pcm + (i * V380_AUDIO_PACKET_BYTES),
                               V380_AUDIO_PACKET_BYTES) ||
            !audio_push(c, frame, b.len)) {
            break;
        }
    }
    uint32_t added = (uint32_t)(s.seq - before);
    t->packets += added;
    rs->stream_stats[c->camera][c->quality].audio_packets += added;
    t->octets += (uint64_t)added * (uint64_t)V380_AUDIO_PACKET_BYTES;
    t->seq = s.seq;
    flush(rs, idx, loop);
}

void v380_rtsp_publish_audio(v380_rtsp_server *rs, v380_loop *loop,
                             uint32_t camera, v380_stream_kind quality,
                             const uint8_t *pcm, size_t packets,
                             uint64_t capture_ms)
{
    if (rs == NULL || loop == NULL || pcm == NULL ||
        camera >= V380_CONFIG_MAX_CAMERAS ||
        (quality != V380_STREAM_SD && quality != V380_STREAM_HD) ||
        (packets <= 0u || packets > V380_AUDIO_MAX_PACKETS)) {
        return;
    }
    v380_rtp_timeline *tl = &rs->timeline[camera][quality];
    uint64_t us = now_us();
    uint32_t ts = 0u;
    if (!v380_rtp_timeline_audio(tl, capture_ms, us, (uint32_t)packets, &ts)) {
        /* The timeline's accumulated pull-down debt covers this frame and it
         * belongs before audio already sent: drop it for every subscriber
         * alike. */
        rs->stream_stats[camera][quality].audio_dropped++;
        return;
    }
    report_timeline(rs, camera, quality, tl);
    for (uint32_t idx = 0; idx < V380_RTSP_MAX_CLIENTS; idx++) {
        v380_rtsp_client *c = &rs->clients[idx];
        if (!c->active || !c->bound || c->camera != camera ||
            (size_t)quality != c->quality || c->state != V380_RTSP_CS_PLAYING ||
            !c->track[V380_RTSP_TRACK_AUDIO].set_up) {
            continue;
        }
        send_audio(rs, idx, loop, pcm, packets, ts, us / 1000u);
    }
}

void v380_rtsp_stream_down(v380_rtsp_server *rs, v380_loop *loop,
                           uint32_t camera, v380_stream_kind quality)
{
    if (rs == NULL || loop == NULL || camera >= V380_CONFIG_MAX_CAMERAS ||
        (quality != V380_STREAM_SD && quality != V380_STREAM_HD)) {
        return;
    }
    /* The camera session that owned the timeline ended. The next one may
     * bring another capture clock (a reboot, a time sync): start afresh. */
    v380_rtp_timeline_reset(&rs->timeline[camera][quality]);
    for (uint32_t idx = 0; idx < V380_RTSP_MAX_CLIENTS; idx++) {
        v380_rtsp_client *c = &rs->clients[idx];
        if (!c->active || !c->bound || c->camera != camera ||
            (size_t)quality != c->quality) {
            continue;
        }
        bool tcp = (c->transport == V380_RTSP_TR_TCP);
        /* The queued bytes belong to the session that just ended; the next
         * keyframe of the reconnected stream restarts the video track. */
        c->track[V380_RTSP_TRACK_VIDEO].keyed = false;
        media_drop_keep_inflight(rs, c);
        audio_drop_keep_inflight(c);
        bool want = (c->ctrl_len > 0u) ||
                    (tcp && ((c->q_bytes > 0u) || (c->audio_count > 0u)));
        if ((c->want_out != want) && (c->watch >= 0)) {
            if (v380_loop_watch_set(loop, c->watch,
                                    want ? (V380_LO_IN | V380_LO_OUT)
                                         : V380_LO_IN) == 0) {
                c->want_out = want;
            }
        }
    }
}
