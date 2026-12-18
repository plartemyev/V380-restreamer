/* SPDX-License-Identifier: GPL-2.0-only */

/* Split from rtsp.c; see rtsp_internal.h. */

#include "rtsp_internal.h"

static uint64_t ntp_ms(void);
static void send_bye(v380_rtsp_server *rs, v380_rtsp_client *c, size_t track);
static void set_out_interest(v380_rtsp_server *rs, uint32_t idx,
                             v380_loop *loop, bool want);
static uint32_t count_stream_demand(const v380_rtsp_server *rs, uint32_t camera,
                                    v380_stream_kind quality);
static void send_sr(v380_rtsp_server *rs, uint32_t idx, v380_loop *loop);

/* Monotonic microseconds; 0 on the (unreachable after boot) clock
 * failure, the same recovery the camera module uses. */
uint64_t now_us(void)
{
    struct timespec ts;
    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0) {
        return 0;
    }
    if (ts.tv_sec < 0 || ts.tv_nsec < 0) {
        return 0;
    }
    return ((uint64_t)ts.tv_sec * 1000000u) + ((uint64_t)ts.tv_nsec / 1000u);
}

uint64_t now_ms(void)
{
    return now_us() / 1000u;
}

/* Wall-clock milliseconds since the Unix epoch, for RTCP NTP timestamps. */
static uint64_t ntp_ms(void)
{
    struct timespec ts;
    if (clock_gettime(CLOCK_REALTIME, &ts) != 0 || ts.tv_sec < 0) {
        return 0; /* advisory data only: report the epoch */
    }
    return ((uint64_t)ts.tv_sec * 1000u) + ((uint64_t)ts.tv_nsec / 1000000u);
}

bool is_retry_errno(int err)
{
    return (err == EAGAIN) || (err == EWOULDBLOCK) || (err == EINTR);
}

bool msg_printf(v380_rtsp_msg *m, const char *fmt, ...)
{
    if (m->len >= sizeof(m->buf)) {
        return false;
    }
    va_list ap;
    va_start(ap, fmt);
    int n = vsnprintf(m->buf + m->len, sizeof(m->buf) - m->len, fmt, ap);
    va_end(ap);
    if (n < 0 || (size_t)n >= sizeof(m->buf) - m->len) {
        return false;
    }
    m->len += (size_t)n;
    return true;
}

/* Status line and CSeq (a request without CSeq still gets its answer). */
bool msg_start(v380_rtsp_msg *m, unsigned code, const char *reason,
               const v380_rtsp_request *req)
{
    if (!msg_printf(m, "RTSP/1.0 %u %s\r\n", code, reason)) {
        return false;
    }
    return !req->has_cseq || msg_printf(m, "CSeq: %u\r\n", req->cseq);
}

/* Session header of an established session. */
bool msg_session(v380_rtsp_msg *m, const v380_rtsp_client *c)
{
    if (c->session[0] == '\0') {
        return false; /* no session was ever established */
    }
    return msg_printf(m, "Session: %s;timeout=%u\r\n", c->session,
                      V380_RTSP_SESSION_TIMEOUT_MS / 1000u);
}

/* Ends the headers; Content-Length announces the body that follows. */
bool msg_end(v380_rtsp_msg *m, size_t body_len)
{
    return msg_printf(m, "Content-Length: %zu\r\n\r\n", body_len);
}

/* Queues one response (head, then body) and starts sending it. A client
 * whose control queue cannot hold the answer is closed. */
void msg_send(v380_rtsp_server *rs, uint32_t idx, v380_loop *loop,
              const v380_rtsp_msg *m, const uint8_t *body, size_t body_len)
{
    if (idx >= V380_RTSP_MAX_CLIENTS) {
        return;
    }
    v380_rtsp_client *c = &rs->clients[idx];
    size_t total = 0;
    if (!v380_util_size_add(m->len, body_len, &total) ||
        total > sizeof(c->ctrl) ||
        !ctrl_append(c, (const uint8_t *)m->buf, m->len)) {
        client_close(rs, idx, loop, "response_queue_full");
        return;
    }
    if (body_len > 0u && !ctrl_append(c, body, body_len)) {
        client_close(rs, idx, loop, "response_queue_full");
        return;
    }
    flush(rs, idx, loop);
}

/* Builds the response to a request that needs no body. */
bool msg_simple(v380_rtsp_msg *m, unsigned code, const char *reason,
                const v380_rtsp_client *c, const v380_rtsp_request *req)
{
    m->len = 0u;
    return msg_start(m, code, reason, req) &&
           (!c->bound || msg_session(m, c)) && msg_end(m, 0u);
}

/* The response to any request without a body. */
void respond_simple(v380_rtsp_server *rs, uint32_t idx, v380_loop *loop,
                    const v380_rtsp_request *req, unsigned code,
                    const char *reason)
{
    v380_rtsp_msg m;
    if (idx >= V380_RTSP_MAX_CLIENTS) {
        return;
    }
    if (!msg_simple(&m, code, reason, &rs->clients[idx], req)) {
        client_close(rs, idx, loop, "response_failed");
        return;
    }
    msg_send(rs, idx, loop, &m, NULL, 0u);
}

/* Closes one descriptor of a client. A failed close is only logged. */
void close_logged(int fd, const char *peer)
{
    if ((fd >= 0) && (v380_net_close(fd) != V380_NET_OK)) {
        v380_log(V380_LOG_DEBUG, V380_RTSP_COMPONENT, "close_failed", "peer=%s",
                 peer);
    }
}

/* Returns a slot to the free state. */
void slot_reset(v380_rtsp_client *c)
{
    memset(c, 0, sizeof(*c));
    c->fd = -1;
    c->watch = -1;
    c->timer = -1;
    for (size_t track = 0; track < V380_RTSP_TRACKS; track++) {
        c->track[track].rtp_fd = -1;
        c->track[track].rtcp_fd = -1;
        c->track[track].rtcp_watch = -1;
    }
    c->state = V380_RTSP_CS_FREE;
}

/* RTCP BYE for a track of a session that was playing (RTP/RTCP). */
static void send_bye(v380_rtsp_server *rs, v380_rtsp_client *c, size_t track)
{
    if (track >= V380_RTSP_TRACKS || !c->track[track].set_up) {
        return; /* only a playing track was ever sent media */
    }
    const v380_rtsp_track *t = &c->track[track];
    uint8_t frame[V380_RTP_INTERLEAVED_HEADER + V380_RTCP_BYE_BYTES];
    v380_rtp_buf b = {frame, sizeof(frame), 0};
    if (v380_rtp_rtcp_bye(&b, t->ssrc, t->rtcp_channel)) {
        /* Best effort: a full queue drops the BYE. */
        (void)track_append(rs, c, track, frame, b.len);
    }
}

static void set_out_interest(v380_rtsp_server *rs, uint32_t idx,
                             v380_loop *loop, bool want)
{
    v380_rtsp_client *c = &rs->clients[idx];
    if (c->want_out == want) {
        return;
    }
    if (c->watch < 0 || v380_loop_watch_set(loop, c->watch,
                                            want ? (V380_LO_IN | V380_LO_OUT)
                                                 : V380_LO_IN) != 0) {
        client_close(rs, idx, loop, "watch_failed");
        return;
    }
    c->want_out = want;
}

/* Flushes a TCP-interleaved session while preserving exact framing boundaries:
 * an already-started audio or video "$" frame finishes completely before any
 * response or other track writes to the same TCP socket. */
flush_err flush_tcp(v380_rtsp_server *rs, v380_rtsp_client *c)
{
    if ((c->audio_count > 0u) && (c->audio_q[c->audio_head].sent > 0u)) {
        flush_err rc = audio_send_head_tcp(c);
        if ((rc != V380_RTSP_FLUSH_OK) ||
            ((c->audio_count > 0u) && (c->audio_q[c->audio_head].sent > 0u))) {
            return rc;
        }
    }
    if ((c->q_count > 0u) && (c->q_frame_end > c->q_first)) {
        flush_err rc = media_finish_frame_tcp(rs, c);
        if ((rc != V380_RTSP_FLUSH_OK) ||
            ((c->q_count > 0u) && (c->q_frame_end > c->q_first))) {
            return rc;
        }
    }
    flush_err rc = ctrl_flush(c);
    if ((rc != V380_RTSP_FLUSH_OK) || (c->ctrl_len > 0u)) {
        return rc;
    }
    rc = track_flush(rs, c, V380_RTSP_TRACK_VIDEO);
    if ((rc != V380_RTSP_FLUSH_OK) || (c->q_count > 0u)) {
        return rc;
    }
    return track_flush(rs, c, V380_RTSP_TRACK_AUDIO);
}

/* Sends what the sockets take now, responses first (a PLAY answer must
 * precede the first RTP packet). Closes the client on a socket error. */
void flush(v380_rtsp_server *rs, uint32_t idx, v380_loop *loop)
{
    if (idx >= V380_RTSP_MAX_CLIENTS) {
        return;
    }
    v380_rtsp_client *c = &rs->clients[idx];
    bool tcp = (c->transport == V380_RTSP_TR_TCP);
    /* Media is only ever queued behind a transport. */
    if ((c->q_count != 0u || c->audio_count != 0u) &&
        c->transport == V380_RTSP_TR_NONE) {
        media_drop(rs, c);
        audio_drop(c);
        client_close(rs, idx, loop, "queue_without_transport");
        return;
    }
    flush_err rc;
    if (tcp) {
        rc = flush_tcp(rs, c);
    } else {
        rc = ctrl_flush(c);
        if ((rc == V380_RTSP_FLUSH_OK) && (c->ctrl_len == 0u)) {
            rc = track_flush(rs, c, V380_RTSP_TRACK_VIDEO);
            if (rc == V380_RTSP_FLUSH_OK) {
                rc = track_flush(rs, c, V380_RTSP_TRACK_AUDIO);
            }
        }
    }
    if (rc != V380_RTSP_FLUSH_OK) {
        client_close(rs, idx, loop, "send_error");
        return;
    }
    set_out_interest(rs, idx, loop,
                     (c->ctrl_len > 0u) ||
                         (tcp && ((c->q_bytes > 0u) || (c->audio_count > 0u))));
}

uint32_t v380_rtsp_client_count(const v380_rtsp_server *rs)
{
    if (rs == NULL) {
        return 0u;
    }
    uint32_t count = 0u;
    for (uint32_t i = 0u; i < V380_RTSP_MAX_CLIENTS; i++) {
        if (rs->clients[i].active) {
            count++;
        }
    }
    return count;
}

uint32_t v380_rtsp_stream_clients(const v380_rtsp_server *rs, uint32_t camera,
                                  v380_stream_kind quality)
{
    if (rs == NULL || camera >= V380_CONFIG_MAX_CAMERAS ||
        (quality != V380_STREAM_SD && quality != V380_STREAM_HD)) {
        return 0u;
    }
    uint32_t count = 0u;
    for (uint32_t i = 0u; i < V380_RTSP_MAX_CLIENTS; i++) {
        const v380_rtsp_client *c = &rs->clients[i];
        if (c->active && c->bound && (c->camera == camera) &&
            (c->quality == (size_t)quality)) {
            count++;
        }
    }
    return count;
}

/* Counts active clients currently demanding a camera stream: either bound to
 * it (READY/PLAYING) or waiting for its SDP parameter sets (wait_sdp). */
static uint32_t count_stream_demand(const v380_rtsp_server *rs, uint32_t camera,
                                    v380_stream_kind quality)
{
    if (camera >= V380_CONFIG_MAX_CAMERAS ||
        (quality != V380_STREAM_SD && quality != V380_STREAM_HD)) {
        return 0u;
    }
    uint32_t count = 0u;
    for (uint32_t i = 0u; i < V380_RTSP_MAX_CLIENTS; i++) {
        const v380_rtsp_client *c = &rs->clients[i];
        if (!c->active) {
            continue;
        }
        bool bound = c->bound && (c->camera == camera) &&
                     (c->quality == (size_t)quality);
        bool waiting = c->wait_sdp && (c->sdp_camera == camera) &&
                       (c->sdp_quality == quality);
        if (bound || waiting) {
            count++;
        }
    }
    return count;
}

void notify_demand(const v380_rtsp_server *rs, uint32_t camera,
                   v380_stream_kind quality)
{
    if (camera >= V380_CONFIG_MAX_CAMERAS ||
        (quality != V380_STREAM_SD && quality != V380_STREAM_HD)) {
        return;
    }
    rs->sink->stream_demand(camera, quality,
                            count_stream_demand(rs, camera, quality));
}

/* Releases a client slot: RTCP BYE for every track that was playing, then
 * timer, watchers, descriptors, and queued media. reason names the cause. */
void client_close(v380_rtsp_server *rs, uint32_t idx, v380_loop *loop,
                  const char *reason)
{
    if (!V380_ASSERT(idx < V380_RTSP_MAX_CLIENTS)) {
        return;
    }
    v380_rtsp_client *c = &rs->clients[idx];
    if (!V380_ASSERT(c->active)) {
        return;
    }
    bool was_bound = c->bound;
    uint32_t cam = c->camera;
    v380_stream_kind qi = (v380_stream_kind)c->quality;
    bool was_wait = c->wait_sdp;
    uint32_t sdp_cam = c->sdp_camera;
    v380_stream_kind sdp_qi = c->sdp_quality;
    bool playing = (c->state == V380_RTSP_CS_PLAYING);
    if (playing) {
        for (size_t track = 0; track < V380_RTSP_TRACKS; track++) {
            if (c->track[track].set_up) {
                send_bye(rs, c, track);
            }
        }
        /* Best effort only: the flush results have no recovery path. A
         * partly written TCP interleaved frame finishes before any queued
         * control response enters the same stream. */
        if (c->transport == V380_RTSP_TR_TCP) {
            (void)flush_tcp(rs, c);
        } else {
            (void)ctrl_flush(c);
            for (size_t track = 0; track < V380_RTSP_TRACKS; track++) {
                (void)track_flush(rs, c, track);
            }
        }
    }
    if (c->timer >= 0) {
        v380_loop_timer_cancel(loop, c->timer);
    }
    if (c->watch >= 0) {
        v380_loop_unwatch(loop, c->watch);
    }
    close_logged(c->fd, c->peer_ip);
    close_udp_tracks(c, loop);
    media_drop(rs, c);
    audio_drop(c);
    uint64_t packets = c->track[0].packets + c->track[1].packets;
    uint64_t dropped = c->track[0].dropped + c->track[1].dropped;
    v380_log(playing ? V380_LOG_INFO : V380_LOG_DEBUG, V380_RTSP_COMPONENT,
             "closed",
             "client=%u peer=%s reason=%s requests=%llu "
             "packets=%llu dropped=%llu",
             idx, c->peer_ip, reason, (unsigned long long)c->requests,
             (unsigned long long)packets, (unsigned long long)dropped);
    slot_reset(c);
    if (was_bound) {
        notify_demand(rs, cam, qi);
    }
    if (was_wait && (!was_bound || sdp_cam != cam || sdp_qi != qi)) {
        notify_demand(rs, sdp_cam, sdp_qi);
    }
}

/* Arms the client timer for the earliest due event: the end of the
 * DESCRIBE wait, the next sender report, or the session timeout. A client
 * whose timer cannot be armed is closed instead of staying unwatched. */
void client_schedule(v380_rtsp_server *rs, uint32_t idx, v380_loop *loop)
{
    if (!V380_ASSERT(idx < V380_RTSP_MAX_CLIENTS)) {
        return;
    }
    v380_rtsp_client *c = &rs->clients[idx];
    if (!V380_ASSERT(c->active)) {
        return;
    }
    if (c->timer >= 0) {
        v380_loop_timer_cancel(loop, c->timer);
        c->timer = -1;
    }
    uint64_t now = now_ms();
    uint64_t deadline = c->last_activity_ms + V380_RTSP_SESSION_TIMEOUT_MS;
    if ((c->state != V380_RTSP_CS_PLAYING) && (c->setup_deadline_ms != 0u) &&
        (c->setup_deadline_ms < deadline)) {
        deadline = c->setup_deadline_ms;
    }
    if (c->wait_sdp && (c->sdp_deadline_ms < deadline)) {
        deadline = c->sdp_deadline_ms;
    }
    if ((c->state == V380_RTSP_CS_PLAYING) && (c->sr_due_ms < deadline)) {
        deadline = c->sr_due_ms;
    }
    uint64_t delay = (deadline > now) ? (deadline - now) : 0u;
    if (delay > (uint64_t)UINT32_MAX) {
        delay = V380_RTSP_SESSION_TIMEOUT_MS;
    }
    c->timer =
        v380_loop_timer(loop, (uint32_t)delay, V380_LK_RTSP_TIMER, idx, 0u);
    if (c->timer < 0) {
        v380_log(V380_LOG_WARN, V380_RTSP_COMPONENT, "timer_failed",
                 "client=%u peer=%s errno=%d", idx, c->peer_ip, -c->timer);
        client_close(rs, idx, loop, "timer_failed");
    }
}

/* One sender report per set-up track, each under its own SSRC, every five
 * seconds while the session plays (RTP/RTCP). */
static void send_sr(v380_rtsp_server *rs, uint32_t idx, v380_loop *loop)
{
    if (!V380_ASSERT(idx < V380_RTSP_MAX_CLIENTS)) {
        return;
    }
    v380_rtsp_client *c = &rs->clients[idx];
    if (!V380_ASSERT(c->active)) {
        return;
    }
    if (c->state != V380_RTSP_CS_PLAYING) {
        return; /* reports describe a stream that is being sent */
    }
    uint64_t now = now_us();
    uint64_t ntp = ntp_ms();
    c->sr_due_ms = (now / 1000u) + V380_RTSP_SR_INTERVAL_MS;
    for (size_t track = 0; track < V380_RTSP_TRACKS; track++) {
        v380_rtsp_track *t = &c->track[track];
        uint8_t frame[V380_RTP_INTERLEAVED_HEADER + V380_RTCP_SR_BYTES];
        v380_rtp_buf b = {frame, sizeof(frame), 0};
        if (!t->set_up) {
            continue; /* nothing is sent on this track */
        }
        /* The report maps the stream's timeline onto wall time, and its RTP
         * timestamp names the same instant as its NTP timestamp: the stream
         * clock's reading now (RFC 3550 section 6.4.1). A client that syncs
         * or schedules by reports then reads one mapping from every report.
         * The timestamp of the last packet sent, with the clock of now,
         * moved that mapping by the age of that packet, up to a frame. */
        uint32_t rtp = (track == V380_RTSP_TRACK_AUDIO)
                           ? v380_rtp_audio_ts_from_us(now, 0u)
                           : v380_rtp_ts_from_us(now);
        if (!v380_rtp_rtcp_sr(&b, t->ssrc, t->rtcp_channel, ntp, rtp,
                              (uint32_t)t->packets, (uint32_t)t->octets) ||
            !track_append(rs, c, track, frame, b.len)) {
            continue; /* advisory traffic: retried at the next interval */
        }
    }
    flush(rs, idx, loop);
}

void v380_rtsp_on_timer(v380_rtsp_server *rs, uint32_t id, v380_loop *loop)
{
    if (rs == NULL || loop == NULL || id >= V380_RTSP_MAX_CLIENTS) {
        return;
    }
    v380_rtsp_client *c = &rs->clients[id];
    if (!c->active) {
        return;
    }
    c->timer = -1; /* the fired handle is spent */
    uint64_t now = now_ms();
    if (c->wait_sdp && (now >= c->sdp_deadline_ms)) {
        complete_describe(rs, id, loop);
        if (!rs->clients[id].active) {
            return;
        }
    }
    if ((c->state != V380_RTSP_CS_PLAYING) && (c->setup_deadline_ms != 0u) &&
        (now >= c->setup_deadline_ms)) {
        v380_log(V380_LOG_INFO, V380_RTSP_COMPONENT, "session_timeout",
                 "client=%u peer=%s reason=setup", id, c->peer_ip);
        client_close(rs, id, loop, "session_timeout");
        return;
    }
    if ((now - c->last_activity_ms) >= V380_RTSP_SESSION_TIMEOUT_MS) {
        v380_log(V380_LOG_INFO, V380_RTSP_COMPONENT, "session_timeout",
                 "client=%u peer=%s", id, c->peer_ip);
        client_close(rs, id, loop, "session_timeout");
        return;
    }
    if ((c->state == V380_RTSP_CS_PLAYING) && (now >= c->sr_due_ms)) {
        send_sr(rs, id, loop);
        if (!rs->clients[id].active) {
            return;
        }
    }
    client_schedule(rs, id, loop);
}
