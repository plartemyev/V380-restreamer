/* SPDX-License-Identifier: GPL-2.0-only */

/* Split from camera.c; see camera_internal.h. */

#include "camera_internal.h"

static const char *state_name(v380_cam_state state);
static bool stream_slot(const v380_camera *cam, const v380_camera_stream *st,
                        uint32_t *slot);
static const char *phase_of(v380_cam_state state);
static void close_control(v380_camera *cam, v380_camera_stream *st,
                          v380_loop *loop);
static void cancel_audio_cmd(v380_camera_stream *st, v380_loop *loop);
static void arm_backoff(v380_camera *cam, v380_camera_stream *st,
                        v380_loop *loop, uint32_t delay_ms, uint32_t timer_ms,
                        const char *event, const char *fields);
static void notify_stream_down(const v380_camera *cam,
                               const v380_camera_stream *st,
                               const char *reason);
static void enter_auth_reject(v380_camera *cam, v380_camera_stream *st,
                              v380_loop *loop, const v380_auth_response *resp);
static void start_from_idle_or_backoff(v380_camera *cam, v380_camera_stream *st,
                                       v380_loop *loop, uint32_t demand);
static void watch_response(v380_camera *cam, v380_camera_stream *st,
                           v380_loop *loop, uint32_t timeout_ms);
static size_t tx_total(v380_cam_state state);
static void tx_complete(v380_camera *cam, v380_camera_stream *st,
                        v380_loop *loop);
static void start_prelogin(v380_camera *cam, v380_camera_stream *st,
                           v380_loop *loop);
static bool adopt_control(v380_camera *cam, v380_camera_stream *st,
                          v380_loop *loop);
static void ctrl_flush(v380_camera *cam, v380_camera_stream *st,
                       v380_loop *loop);
static bool ctrl_drain(v380_camera *cam, v380_camera_stream *st,
                       v380_loop *loop);
static void arm_audio_cmd(v380_camera *cam, v380_camera_stream *st,
                          v380_loop *loop);
static void start_media(v380_camera *cam, v380_camera_stream *st,
                        v380_loop *loop);
static void handle_media_ok(v380_camera *cam, v380_camera_stream *st,
                            v380_loop *loop, const v380_media_response *resp);
static void enter_streaming(v380_camera *cam, v380_camera_stream *st,
                            v380_loop *loop);
static void handle_auth_response(v380_camera *cam, v380_camera_stream *st,
                                 v380_loop *loop);
static void handle_prelogin_response(v380_camera *cam, v380_camera_stream *st,
                                     v380_loop *loop);
static void handle_media_response(v380_camera *cam, v380_camera_stream *st,
                                  v380_loop *loop,
                                  const v380_media_response *resp);

static const char *state_name(v380_cam_state state)
{
    return v380_camera_state_name(state);
}

/* True when an on_demand stream has zero subscribers and its linger grace
 * period has elapsed (or was never armed). */
bool linger_expired(const v380_camera_stream *st, uint64_t now)
{
    return st->on_demand && (st->demand == 0u) &&
           ((st->linger_deadline_ms == 0u) || (now >= st->linger_deadline_ms));
}

/* Next timer delay while STREAMING: the 10 s idle watchdog, shortened to any
 * pending on_demand linger deadline when no subscribers remain. */
uint32_t stream_timeout_ms(const v380_camera_stream *st, uint64_t now)
{
    if (!st->on_demand || st->demand > 0u || st->linger_deadline_ms == 0u) {
        return V380_CAM_STREAM_IDLE_MS;
    }
    uint64_t rem =
        (st->linger_deadline_ms > now) ? (st->linger_deadline_ms - now) : 0u;
    return (rem < (uint64_t)V380_CAM_STREAM_IDLE_MS) ? (uint32_t)rem
                                                     : V380_CAM_STREAM_IDLE_MS;
}

const char *quality_name(const v380_camera_stream *st)
{
    if (st->quality >= (uint8_t)V380_STREAM_COUNT) {
        return "?";
    }
    return v380_stream_name((v380_stream_kind)st->quality);
}

/* Loop watcher/timer id for this stream (camera index * 2 + quality).
 * Returns false when st is not one of cam's streams: a programming error
 * the callers treat as fatal for the loop instead of registering a dead id
 * whose dispatch events would be dropped, stalling the stream silently. */
static bool stream_slot(const v380_camera *cam, const v380_camera_stream *st,
                        uint32_t *slot)
{
    if (!V380_ASSERT(st >= cam->streams) ||
        !V380_ASSERT(st < (cam->streams + V380_STREAM_COUNT))) {
        return false;
    }
    *slot = (cam->index * (uint32_t)V380_STREAM_COUNT) +
            (uint32_t)(st - cam->streams);
    return true;
}

/* Log-friendly phase prefix for EOF/error reasons ("auth", "prelogin",
 * "media", "stream"). */
static const char *phase_of(v380_cam_state state)
{
    switch (state) {
    case V380_CAM_CONNECTING:
    case V380_CAM_AUTH_TX:
    case V380_CAM_AUTH_RX:
        return "auth";
    case V380_CAM_PRELOGIN_CONNECTING:
    case V380_CAM_PRELOGIN_TX:
    case V380_CAM_PRELOGIN_RX:
        return "prelogin";
    case V380_CAM_MEDIA_CONNECTING:
    case V380_CAM_MEDIA_TX:
    case V380_CAM_MEDIA_RX:
        return "media";
    case V380_CAM_STREAM_TX:
    case V380_CAM_STREAMING:
        return "stream";
    default:
        return "connect";
    }
}

/* Timer-expiry reason for the current stage (docs/PROTOCOL.md section 11). */
const char *timeout_reason(v380_cam_state state)
{
    switch (state) {
    case V380_CAM_CONNECTING:
        return "connect_timeout";
    case V380_CAM_AUTH_TX:
    case V380_CAM_AUTH_RX:
        return "auth_timeout";
    case V380_CAM_PRELOGIN_CONNECTING:
    case V380_CAM_PRELOGIN_TX:
    case V380_CAM_PRELOGIN_RX:
        return "prelogin_timeout";
    case V380_CAM_MEDIA_CONNECTING:
    case V380_CAM_MEDIA_TX:
    case V380_CAM_MEDIA_RX:
        return "media_timeout";
    case V380_CAM_STREAM_TX:
        return "stream_start_timeout";
    case V380_CAM_STREAMING:
        return "stream_idle";
    default:
        return "state_timeout";
    }
}

/* Zeroizes per-session auth secrets when a session ends or backs off
 * (docs/PROTOCOL.md section 12). */
void wipe_session_secrets(v380_camera_stream *st)
{
    v380_crypto_zero(&st->ticket, sizeof(st->ticket));
    v380_crypto_zero(&st->session, sizeof(st->session));
}

/* Closes the control channel and cancels its heartbeat timer. Every session
 * teardown goes through close_socket, so the control connection never
 * outlives the media session it belongs to (docs/PROTOCOL.md section 4). */
static void close_control(v380_camera *cam, v380_camera_stream *st,
                          v380_loop *loop)
{
    if (st->ctrl_timer >= 0) {
        v380_loop_timer_cancel(loop, st->ctrl_timer);
        st->ctrl_timer = -1;
    }
    if (st->ctrl_watch_slot >= 0) {
        v380_loop_unwatch(loop, st->ctrl_watch_slot);
        st->ctrl_watch_slot = -1;
    }
    if (st->ctrl_fd >= 0) {
        if (v380_net_close(st->ctrl_fd) != V380_NET_OK) {
            v380_log(V380_LOG_WARN, V380_CAM_COMPONENT, "ctrl_close_failed",
                     "camera=%s stream=%s", cam->cfg->name, quality_name(st));
        }
        st->ctrl_fd = -1;
    }
    st->ctrl_tx_left = 0;
}

/* Drops a sound/audio-enable command that has not been written yet; it
 * belongs to the session that is ending. */
static void cancel_audio_cmd(v380_camera_stream *st, v380_loop *loop)
{
    if (st->audio_cmd_timer >= 0) {
        v380_loop_timer_cancel(loop, st->audio_cmd_timer);
        st->audio_cmd_timer = -1;
    }
    st->audio_cmd_left = 0;
}

/* Closes the control channel, the socket, and their timers; state decisions
 * stay with the callers. */
void close_socket(v380_camera *cam, v380_camera_stream *st, v380_loop *loop)
{
    close_control(cam, st, loop);
    cancel_audio_cmd(st, loop);
    if (st->timer >= 0) {
        v380_loop_timer_cancel(loop, st->timer);
        st->timer = -1;
    }
    if (st->watch_slot >= 0) {
        v380_loop_unwatch(loop, st->watch_slot);
        st->watch_slot = -1;
    }
    if (st->fd >= 0) {
        if (v380_net_close(st->fd) != V380_NET_OK) {
            v380_log(V380_LOG_WARN, V380_CAM_COMPONENT, "close_failed",
                     "camera=%s stream=%s", cam->cfg->name, quality_name(st));
        }
        st->fd = -1;
    }
    /* The response, request, and envelope buffers can hold a ticket,
     * session, random key, or encrypted password; never leave them behind,
     * including on failure paths that close before a stage completes. */
    v380_crypto_zero(st->rx, sizeof(st->rx));
    v380_crypto_zero(st->tx, sizeof(st->tx));
    v380_crypto_zero(st->envelope, sizeof(st->envelope));
    st->rx_len = 0;
    if (st->frame_buf != NULL) {
        v380_frame_parser_reset(&st->parser);
    }
}

/* Arms the backoff timer for the next attempt and logs the failure.
 * timer_ms may be shorter than delay_ms when an on_demand linger expires
 * earlier; the logged delay_ms still reports the true backoff duration. A
 * timer table exhaustion is fatal for this camera: abort the loop with a
 * non-zero status rather than leaving a stream stalled forever. */
static void arm_backoff(v380_camera *cam, v380_camera_stream *st,
                        v380_loop *loop, uint32_t delay_ms, uint32_t timer_ms,
                        const char *event, const char *fields)
{
    uint32_t slot = 0;
    if (!stream_slot(cam, st, &slot)) {
        v380_loop_abort(loop, -EINVAL);
        return;
    }
    int handle = v380_loop_timer(loop, timer_ms, V380_LK_TIMER, slot, 0);
    if (handle < 0) {
        st->timer = -1;
        v380_log(V380_LOG_ERROR, V380_CAM_COMPONENT, "timer_failed",
                 "camera=%s stream=%s errno=%d", cam->cfg->name,
                 quality_name(st), -handle);
        v380_loop_abort(loop, handle);
        return;
    }
    st->timer = handle;
    v380_log(V380_LOG_WARN, V380_CAM_COMPONENT, event,
             "camera=%s stream=%s delay_ms=%u%s", cam->cfg->name,
             quality_name(st), delay_ms, (fields != NULL) ? fields : "");
}

/* Logs stream_down with cumulative counters and notifies the RTSP server. */
static void notify_stream_down(const v380_camera *cam,
                               const v380_camera_stream *st, const char *reason)
{
    v380_log(V380_LOG_INFO, V380_CAM_COMPONENT, "stream_down",
             "camera=%s stream=%s reason=%s frames=%llu video_dropped=%llu "
             "audio=%llu audio_dropped=%llu other=%llu malformed=%llu "
             "oversize=%llu timed_out=%llu",
             cam->cfg->name, quality_name(st), reason,
             (unsigned long long)st->stats.video_frames,
             (unsigned long long)st->stats.video_dropped,
             (unsigned long long)st->stats.audio_frames,
             (unsigned long long)st->stats.audio_dropped,
             (unsigned long long)st->stats.other_frames,
             (unsigned long long)st->parser.malformed,
             (unsigned long long)st->parser.oversize,
             (unsigned long long)st->parser.timed_out);
    /* Subscribers keep their RTSP sessions but must restart at the next
     * keyframe; queued media belongs to the session that just ended. */
    cam->sink->stream_down(cam->index, (v380_stream_kind)st->quality);
}

/* Stops an on_demand stream cleanly and returns it to IDLE once no
 * subscribers remain and the linger period has elapsed. */
void enter_idle(v380_camera *cam, v380_camera_stream *st, v380_loop *loop,
                const char *reason)
{
    if (st->state == V380_CAM_STREAMING) {
        notify_stream_down(cam, st, reason);
    }
    detach_ptz_stream(cam, st, loop);
    close_socket(cam, st, loop);
    wipe_session_secrets(st);
    st->state = V380_CAM_IDLE;
    st->failures = 0u;
    st->linger_deadline_ms = 0u;
    st->backoff_until_ms = 0u;
    v380_log(V380_LOG_INFO, V380_CAM_COMPONENT, "stream_idle",
             "camera=%s stream=%s reason=%s", cam->cfg->name, quality_name(st),
             reason);
}

/* Shortens a backoff timer to the on_demand linger deadline when no
 * subscribers remain and the linger expires before the backoff. */
uint32_t backoff_timer_ms(const v380_camera_stream *st, uint64_t now,
                          uint32_t delay_ms)
{
    if (!st->on_demand || st->demand > 0u || st->linger_deadline_ms == 0u ||
        st->linger_deadline_ms >= st->backoff_until_ms) {
        return delay_ms;
    }
    return (st->linger_deadline_ms > now)
               ? (uint32_t)(st->linger_deadline_ms - now)
               : 0u;
}

/* Network-class failure: exponential backoff with jitter. */
void enter_backoff(v380_camera *cam, v380_camera_stream *st, v380_loop *loop,
                   const char *reason)
{
    uint64_t now = monotonic_ms();
    if (linger_expired(st, now)) {
        enter_idle(cam, st, loop, "no_subscribers");
        return;
    }
    if (st->state == V380_CAM_STREAMING) {
        notify_stream_down(cam, st, reason);
    }
    detach_ptz_stream(cam, st, loop);
    st->failures++;
    st->stats.reconnects++;
    uint32_t delay =
        jitter_delay(cam, v380_camera_backoff_base_ms(st->failures));
    close_socket(cam, st, loop);
    wipe_session_secrets(st);
    st->state = V380_CAM_BACKOFF;
    st->backoff_until_ms = now + (uint64_t)delay;
    uint32_t timer_ms = backoff_timer_ms(st, now, delay);
    char fields[64];
    (void)snprintf(fields, sizeof(fields), " reason=%s", reason);
    arm_backoff(cam, st, loop, delay, timer_ms, "reconnect", fields);
}

/* Auth-level rejection (1011/1012/1018): configuration problem with an
 * actionable hint; minute-scale backoff with the same jitter. */
static void enter_auth_reject(v380_camera *cam, v380_camera_stream *st,
                              v380_loop *loop, const v380_auth_response *resp)
{
    v380_auth_class cls = v380_auth_classify(resp->result);
    const char *name = v380_auth_class_name(cls);
    const char *hint = "check camera configuration";
    if (cls == V380_AUTH_CLASS_REJECT_USER) {
        hint = "check username/id";
        st->stats.auth_fail_user++;
    } else if (cls == V380_AUTH_CLASS_REJECT_PASSWORD) {
        hint = "check password_file";
        st->stats.auth_fail_pass++;
    } else if (cls == V380_AUTH_CLASS_REJECT_DEVICE) {
        hint = "check camera id";
        st->stats.auth_fail_device++;
    }
    uint64_t now = monotonic_ms();
    uint32_t delay = jitter_delay(cam, V380_CAM_AUTH_REJECT_BACKOFF_MS);
    close_socket(cam, st, loop);
    wipe_session_secrets(st);
    st->failures = 0;
    st->stats.reconnects++;
    st->state = V380_CAM_BACKOFF;
    st->backoff_until_ms = now + (uint64_t)delay;
    uint32_t timer_ms = backoff_timer_ms(st, now, delay);
    char fields[128];
    (void)snprintf(fields, sizeof(fields), " result=%s hint=\"%s\"", name,
                   hint);
    arm_backoff(cam, st, loop, delay, timer_ms, "auth_rejected", fields);
}

/* Maps a read failure in the current stage to its reason string
 * ("<phase>_eof" / "<phase>_read_error") and enters the backoff. */
void io_failed(v380_camera *cam, v380_camera_stream *st, v380_loop *loop,
               v380_net_err rc)
{
    char reason[V380_CAM_REASON_MAX];
    (void)snprintf(reason, sizeof(reason), "%s_%s", phase_of(st->state),
                   (rc == V380_NET_EOF) ? "eof" : "read_error");
    enter_backoff(cam, st, loop, reason);
}

/* Opens a TCP connection for the next handshake stage (the request for that
 * stage is already laid out in st->tx when one is needed). */
void connect_next(v380_camera *cam, v380_camera_stream *st, v380_loop *loop,
                  v380_cam_state next)
{
    if (st->fd >= 0) {
        return;
    }
    uint32_t slot = 0;
    if (!stream_slot(cam, st, &slot)) {
        v380_loop_abort(loop, -EINVAL);
        return;
    }
    if (next == V380_CAM_CONNECTING) {
        st->stats.connects++;
    }
    int fd = -1;
    if (v380_net_connect_start(cam->cfg->ip_net, cam->cfg->port, &fd) !=
        V380_NET_OK) {
        /* Immediate failure (e.g. connection refused): the same bounded
         * retry path as late failures, driven by the backoff timer. */
        enter_backoff(cam, st, loop, "connect_refused");
        return;
    }
    st->fd = fd;
    st->watch_slot =
        v380_loop_watch(loop, fd, V380_LK_CAMERA, slot, V380_LO_OUT);
    if (st->watch_slot < 0) {
        (void)v380_net_close(fd);
        st->fd = -1;
        enter_backoff(cam, st, loop, "watch_failed");
        return;
    }
    st->timer = v380_loop_timer(loop, V380_CAM_CONNECT_TIMEOUT_MS,
                                V380_LK_TIMER, slot, 0);
    if (st->timer < 0) {
        st->timer = -1;
        enter_backoff(cam, st, loop, "timer_failed");
        return;
    }
    st->state = next;
    v380_log(V380_LOG_DEBUG, V380_CAM_COMPONENT, "connecting",
             "camera=%s stream=%s state=%s", cam->cfg->name, quality_name(st),
             state_name(st->state));
}

void v380_camera_start(v380_camera *cam, v380_loop *loop)
{
    if (cam == NULL || loop == NULL || cam->cfg == NULL) {
        return;
    }
    for (size_t qi = 0; qi < V380_STREAM_COUNT; qi++) {
        v380_camera_stream *st = &cam->streams[qi];
        if (st->configured && !st->on_demand && st->state == V380_CAM_IDLE) {
            connect_next(cam, st, loop, V380_CAM_CONNECTING);
        }
    }
}

/* Replaces the outstanding timer with a fresh timeout; used on every stage
 * transition that keeps the connection (docs/PROTOCOL.md section 11). */
void rearm_timer(v380_camera *cam, v380_camera_stream *st, v380_loop *loop,
                 uint32_t timeout_ms)
{
    uint32_t slot = 0;
    if (!stream_slot(cam, st, &slot)) {
        v380_loop_abort(loop, -EINVAL);
        return;
    }
    if (st->timer >= 0) {
        v380_loop_timer_cancel(loop, st->timer);
    }
    st->timer = v380_loop_timer(loop, timeout_ms, V380_LK_TIMER, slot, 0);
    if (st->timer < 0) {
        st->timer = -1;
        enter_backoff(cam, st, loop, "timer_failed");
    }
}

/* Cancels any pending backoff timer and starts a fresh auth connection. */
static void start_from_idle_or_backoff(v380_camera *cam, v380_camera_stream *st,
                                       v380_loop *loop, uint32_t demand)
{
    if (st->timer >= 0) {
        v380_loop_timer_cancel(loop, st->timer);
        st->timer = -1;
    }
    st->backoff_until_ms = 0u;
    v380_log(V380_LOG_INFO, V380_CAM_COMPONENT, "stream_demand",
             "camera=%s stream=%s subscribers=%u", cam->cfg->name,
             quality_name(st), demand);
    connect_next(cam, st, loop, V380_CAM_CONNECTING);
}

void v380_camera_set_demand(v380_camera *cam, size_t qi, v380_loop *loop,
                            uint32_t demand)
{
    if (cam == NULL || loop == NULL || cam->cfg == NULL ||
        qi >= V380_STREAM_COUNT) {
        return;
    }
    v380_camera_stream *st = &cam->streams[qi];
    st->demand = demand;
    if (!st->configured || !st->on_demand) {
        return;
    }
    uint64_t now = monotonic_ms();
    if (demand > 0u) {
        st->linger_deadline_ms = 0u;
        if (st->state == V380_CAM_IDLE) {
            start_from_idle_or_backoff(cam, st, loop, demand);
        } else if (st->state == V380_CAM_STREAMING) {
            rearm_timer(cam, st, loop, V380_CAM_STREAM_IDLE_MS);
        } else if (st->state == V380_CAM_BACKOFF) {
            if (now >= st->backoff_until_ms) {
                start_from_idle_or_backoff(cam, st, loop, demand);
            } else {
                rearm_timer(cam, st, loop,
                            (uint32_t)(st->backoff_until_ms - now));
            }
        }
        return;
    }
    if (st->state == V380_CAM_IDLE) {
        st->linger_deadline_ms = 0u;
        return;
    }
    if (st->linger_deadline_ms == 0u) {
        st->linger_deadline_ms = now + (uint64_t)V380_CAM_ONDEMAND_LINGER_MS;
    }
    if (st->state == V380_CAM_STREAMING) {
        rearm_timer(cam, st, loop, stream_timeout_ms(st, now));
    } else if ((st->state == V380_CAM_BACKOFF) &&
               (st->backoff_until_ms > st->linger_deadline_ms)) {
        uint32_t rem = (st->linger_deadline_ms > now)
                           ? (uint32_t)(st->linger_deadline_ms - now)
                           : 0u;
        rearm_timer(cam, st, loop, rem);
    }
}

void v380_camera_touch(v380_camera *cam, size_t qi, v380_loop *loop)
{
    if (cam == NULL || loop == NULL || cam->cfg == NULL ||
        qi >= V380_STREAM_COUNT) {
        return;
    }
    v380_camera_stream *st = &cam->streams[qi];
    if (!st->configured || !st->on_demand || st->demand > 0u) {
        return;
    }
    uint64_t now = monotonic_ms();
    st->linger_deadline_ms = now + (uint64_t)V380_CAM_ONDEMAND_LINGER_MS;
    if (st->state == V380_CAM_IDLE) {
        start_from_idle_or_backoff(cam, st, loop, 0u);
    } else if (st->state == V380_CAM_STREAMING) {
        rearm_timer(cam, st, loop, stream_timeout_ms(st, now));
    }
}

/* Moves the watcher to IN interest and re-arms the stage timer; used when a
 * request is fully written and the response is pending. */
static void watch_response(v380_camera *cam, v380_camera_stream *st,
                           v380_loop *loop, uint32_t timeout_ms)
{
    if (v380_loop_watch_set(loop, st->watch_slot, V380_LO_IN) != 0) {
        enter_backoff(cam, st, loop, "watch_failed");
        return;
    }
    rearm_timer(cam, st, loop, timeout_ms);
}

/* Request size for the current TX stage. The 377, 301, and 303 requests
 * all use the same 256-byte login buffer (docs/PROTOCOL.md sections 4-6),
 * so one case covers the three equal-sized constants. */
static size_t tx_total(v380_cam_state state)
{
    switch (state) {
    case V380_CAM_AUTH_TX:
        return V380_AUTH_REQ_SIZE;
    case V380_CAM_PRELOGIN_TX:
    case V380_CAM_MEDIA_TX:
    case V380_CAM_STREAM_TX:
        return V380_MEDIA_REQ_SIZE;
    default:
        return 0;
    }
}

/* CONNECTING/PRELOGIN_CONNECTING/MEDIA_CONNECTING: socket became writable
 * -> verify and move into the TX stage; the auth stage also builds the
 * envelope and the 1167 request here. */
void on_connected(v380_camera *cam, v380_camera_stream *st, v380_loop *loop)
{
    if (cam->cfg == NULL) {
        return;
    }
    if (v380_net_connect_finish(st->fd) != V380_NET_OK) {
        enter_backoff(cam, st, loop, "connect_failed");
        return;
    }
    switch (st->state) {
    case V380_CAM_CONNECTING:
        if (v380_crypto_rand_alnum((char *)st->envelope, V380_AUTH_KEY_LEN) !=
            V380_CRYPTO_OK) {
            enter_backoff(cam, st, loop, "rng_failed");
            return;
        }
        if ((v380_auth_build_envelope(cam->cfg->password,
                                      cam->cfg->password_len, st->envelope,
                                      st->envelope) != V380_AUTH_E_OK) ||
            (v380_auth_build_request(cam->cfg->id, cam->cfg->username,
                                     st->envelope, st->tx) != V380_AUTH_E_OK)) {
            enter_backoff(cam, st, loop, "request_failed");
            return;
        }
        st->tx_left = V380_AUTH_REQ_SIZE;
        st->state = V380_CAM_AUTH_TX;
        break;
    case V380_CAM_PRELOGIN_CONNECTING:
        st->state = V380_CAM_PRELOGIN_TX;
        break;
    case V380_CAM_MEDIA_CONNECTING:
        st->state = V380_CAM_MEDIA_TX;
        break;
    default:
        if (!V380_ASSERT(false)) {
            enter_backoff(cam, st, loop, "state_error");
        }
        return;
    }
    /* Keep OUT interest until the whole request is written. */
    if (v380_loop_watch_set(loop, st->watch_slot, V380_LO_OUT) != 0) {
        enter_backoff(cam, st, loop, "watch_failed");
    }
}

/* TX stage finished: advance to the response wait (or to STREAMING for the
 * cmd 303 write). */
static void tx_complete(v380_camera *cam, v380_camera_stream *st,
                        v380_loop *loop)
{
    switch (st->state) {
    case V380_CAM_AUTH_TX:
        st->state = V380_CAM_AUTH_RX;
        st->rx_len = 0;
        watch_response(cam, st, loop, V380_CAM_AUTH_TIMEOUT_MS);
        break;
    case V380_CAM_PRELOGIN_TX:
        st->state = V380_CAM_PRELOGIN_RX;
        st->rx_len = 0;
        watch_response(cam, st, loop, V380_CAM_PRELOGIN_TIMEOUT_MS);
        break;
    case V380_CAM_MEDIA_TX:
        st->state = V380_CAM_MEDIA_RX;
        st->rx_len = 0;
        watch_response(cam, st, loop, V380_CAM_MEDIA_TIMEOUT_MS);
        break;
    case V380_CAM_STREAM_TX:
        enter_streaming(cam, st, loop);
        break;
    default:
        if (!V380_ASSERT(false)) {
            enter_backoff(cam, st, loop, "state_error");
        }
        break;
    }
}

/* TX stages: write remaining request bytes, then wait for the response. */
void on_writable(v380_camera *cam, v380_camera_stream *st, v380_loop *loop)
{
    size_t total = tx_total(st->state);
    if (total <= 0 || st->tx_left > total) {
        enter_backoff(cam, st, loop, "state_error");
        return;
    }
    size_t sent = total - st->tx_left;
    size_t remaining = st->tx_left;
    v380_net_err rc = v380_net_write(st->fd, st->tx + sent, &remaining);
    st->tx_left = remaining;
    if (rc == V380_NET_WOULD_BLOCK) {
        return; /* the loop re-reports writability */
    }
    if (rc != V380_NET_OK) {
        enter_backoff(cam, st, loop, "send_failed");
        return;
    }
    v380_crypto_zero(st->tx, sizeof(st->tx)); /* sent; wipe the copy */
    tx_complete(cam, st, loop);
}

/* AUTH_RX success path: keep the ticket/session for 377/301, close the auth
 * connection, and continue with the prelogin. The parsed ticket/session are
 * copied into the stream state, which is wiped on shutdown. */
static void start_prelogin(v380_camera *cam, v380_camera_stream *st,
                           v380_loop *loop)
{
    if (v380_prelogin_build_request(cam->cfg->id, st->ticket, st->tx) !=
        V380_PRELOGIN_E_OK) {
        enter_backoff(cam, st, loop, "prelogin_build");
        return;
    }
    st->tx_left = V380_PRELOGIN_REQ_SIZE;
    st->rx_len = 0;
    connect_next(cam, st, loop, V380_CAM_PRELOGIN_CONNECTING);
}

/* PRELOGIN_RX success: the 377/477 connection becomes the session's control
 * channel (docs/PROTOCOL.md section 4). It is re-registered with the control
 * event kind and gains the periodic heartbeat timer. close_socket no longer
 * runs at this transition, so the handshake buffers are wiped here: cmd 377
 * carried the ticket. Returns false, after entering the backoff, when the
 * control channel cannot be armed. */
static bool adopt_control(v380_camera *cam, v380_camera_stream *st,
                          v380_loop *loop)
{
    uint32_t slot = 0;
    if (!stream_slot(cam, st, &slot)) {
        v380_loop_abort(loop, -EINVAL);
        return false;
    }
    if (st->timer >= 0) {
        v380_loop_timer_cancel(loop, st->timer);
        st->timer = -1;
    }
    v380_crypto_zero(st->rx, sizeof(st->rx));
    v380_crypto_zero(st->tx, sizeof(st->tx));
    st->rx_len = 0;
    v380_loop_unwatch(loop, st->watch_slot);
    st->watch_slot = -1;
    st->ctrl_fd = st->fd;
    st->fd = -1;
    st->ctrl_tx_left = 0;
    st->ctrl_watch_slot = v380_loop_watch(
        loop, st->ctrl_fd, V380_LK_CAMERA_CTRL, slot, V380_LO_IN);
    st->ctrl_timer = -1;
    if (st->ctrl_watch_slot < 0) {
        st->ctrl_watch_slot = -1;
        enter_backoff(cam, st, loop, "ctrl_watch_failed");
        return false;
    }
    st->ctrl_timer =
        v380_loop_timer(loop, V380_CAM_CTRL_FIRST_MS, V380_LK_CTRL_TIMER, slot,
                        V380_CAM_CTRL_PERIOD_MS);
    if (st->ctrl_timer < 0) {
        st->ctrl_timer = -1;
        enter_backoff(cam, st, loop, "ctrl_timer_failed");
        return false;
    }
    return true;
}

/* Writes the queued heartbeat. A partial beat keeps OUT interest until it is
 * complete; a write error means the control channel is lost, and with it the
 * session: the stream reconnects through the bounded backoff
 * (docs/PROTOCOL.md section 4). */
static void ctrl_flush(v380_camera *cam, v380_camera_stream *st,
                       v380_loop *loop)
{
    size_t before = st->ctrl_tx_left;
    if (before == 0u) {
        return; /* nothing queued */
    }
    size_t off = V380_PRELOGIN_CTRL_FRAME_SIZE - before;
    size_t remaining = before;
    v380_net_err rc =
        v380_net_write(st->ctrl_fd, st->ctrl_tx + off, &remaining);
    st->ctrl_tx_left = remaining;
    if (rc == V380_NET_WOULD_BLOCK) {
        if (v380_loop_watch_set(loop, st->ctrl_watch_slot,
                                V380_LO_IN | V380_LO_OUT) != 0) {
            enter_backoff(cam, st, loop, "ctrl_watch_failed");
        }
        return;
    }
    if (rc != V380_NET_OK) {
        enter_backoff(cam, st, loop, "ctrl_write_error");
        return;
    }
    /* The beat is complete: only a peer close needs watching again. */
    if (v380_loop_watch_set(loop, st->ctrl_watch_slot, V380_LO_IN) != 0) {
        enter_backoff(cam, st, loop, "ctrl_watch_failed");
    }
}

/* The camera sends no payload on the control channel (docs/PROTOCOL.md
 * section 4): input means the peer closed it. Anything else is drained and
 * ignored. Returns false once the control channel is lost. */
static bool ctrl_drain(v380_camera *cam, v380_camera_stream *st,
                       v380_loop *loop)
{
    uint8_t sink[V380_CAM_CTRL_SINK_SIZE];
    size_t got = 0;
    v380_net_err rc = v380_net_read(st->ctrl_fd, sink, sizeof(sink), &got);
    if (rc == V380_NET_EOF) {
        enter_backoff(cam, st, loop, "ctrl_eof");
        return false;
    }
    if (rc == V380_NET_ERROR) {
        enter_backoff(cam, st, loop, "ctrl_read_error");
        return false;
    }
    return true;
}

void v380_camera_on_ctrl_event(v380_camera *cam, size_t qi, v380_loop *loop,
                               uint32_t events)
{
    if (cam == NULL || loop == NULL || qi >= V380_STREAM_COUNT) {
        return;
    }
    v380_camera_stream *st = &cam->streams[qi];
    if (st->ctrl_fd < 0) {
        return; /* stale event after the control channel closed */
    }
    if ((events & V380_LO_ERROR) != 0) {
        enter_backoff(cam, st, loop, "ctrl_hangup");
        return;
    }
    if ((events & V380_LO_IN) != 0 && !ctrl_drain(cam, st, loop)) {
        return;
    }
    if ((events & V380_LO_OUT) != 0) {
        ctrl_flush(cam, st, loop);
    }
}

void v380_camera_on_ctrl_timer(v380_camera *cam, size_t qi, v380_loop *loop)
{
    if (cam == NULL || loop == NULL || qi >= V380_STREAM_COUNT) {
        return;
    }
    v380_camera_stream *st = &cam->streams[qi];
    if (st->ctrl_fd < 0) {
        return; /* stale expiry after the control channel closed */
    }
    if (st->ctrl_tx_left > 0u) {
        return; /* the previous beat is still partly written */
    }
    v380_prelogin_build_heartbeat(st->ctrl_tx);
    st->ctrl_tx_left = V380_PRELOGIN_CTRL_FRAME_SIZE;
    ctrl_flush(cam, st, loop);
}

/* True while the audio-enable command has bytes already on the wire. */
bool audio_cmd_in_flight(const v380_camera_stream *st)
{
    return (st->audio_cmd_left > 0u) &&
           (st->audio_cmd_left < V380_MEDIA_CMD_SIZE);
}

/* True while the audio-enable command is due (its timer fired) or partly
 * written; the media-socket writer must finish it before a PTZ frame. */
bool audio_cmd_ready(const v380_camera_stream *st)
{
    return (st->audio_cmd_left > 0u) && (st->audio_cmd_timer < 0);
}

/* Writes the queued sound/audio-enable command onto the media connection. A
 * partial write keeps OUT interest until the frame is complete, after which
 * only a peer close is watched again (PTZ frames pending on the same socket
 * keep their own OUT interest); a write error is a lost media connection
 * like any other send failure. A partially written PTZ frame owns the wire
 * until the next OUT wake resumes it, so this writer waits. */
void flush_audio_cmd(v380_camera *cam, v380_camera_stream *st, v380_loop *loop)
{
    if (ptz_frame_in_flight(cam, st)) {
        return; /* the PTZ writer resumes its frame first */
    }
    size_t off = V380_MEDIA_CMD_SIZE - st->audio_cmd_left;
    size_t remaining = st->audio_cmd_left;
    v380_net_err rc = v380_net_write(st->fd, st->audio_cmd + off, &remaining);
    st->audio_cmd_left = remaining;
    if (rc == V380_NET_WOULD_BLOCK) {
        if (v380_loop_watch_set(loop, st->watch_slot,
                                V380_LO_IN | V380_LO_OUT) != 0) {
            enter_backoff(cam, st, loop, "watch_failed");
        }
        return;
    }
    if (rc != V380_NET_OK) {
        enter_backoff(cam, st, loop, "audio_cmd_failed");
        return;
    }
    bool ptz_waiting = (cam->ptz_stream == (int)st->quality) &&
                       v380_ptz_queue_has_pending(&cam->ptz);
    if (!ptz_waiting && st->watch_slot >= 0) {
        if (v380_loop_watch_set(loop, st->watch_slot, V380_LO_IN) != 0) {
            enter_backoff(cam, st, loop, "watch_failed");
        }
    }
}

void v380_camera_on_audio_cmd_timer(v380_camera *cam, size_t qi,
                                    v380_loop *loop)
{
    if (cam == NULL || loop == NULL || qi >= V380_STREAM_COUNT) {
        return;
    }
    v380_camera_stream *st = &cam->streams[qi];
    st->audio_cmd_timer = -1; /* the fired handle is spent */
    if ((st->audio_cmd_left == 0u) || (st->state != V380_CAM_STREAMING) ||
        (st->fd < 0)) {
        st->audio_cmd_left = 0u; /* the session ended before the delay */
        return;
    }
    flush_audio_cmd(cam, st, loop);
}

/* Queues the app's sound/audio-enable command for the session that just
 * reached STREAMING: it goes out on the media connection after the app's
 * 0.2-0.4 s delay (docs/PROTOCOL.md section 6). The camera streams with or
 * without it, so a timer that cannot be armed only skips the command. */
static void arm_audio_cmd(v380_camera *cam, v380_camera_stream *st,
                          v380_loop *loop)
{
    uint32_t slot = 0;
    v380_media_build_audio_enable(st->audio_enabled, st->audio_cmd);
    st->audio_cmd_left = V380_MEDIA_CMD_SIZE;
    if (!stream_slot(cam, st, &slot)) {
        st->audio_cmd_left = 0u;
        return;
    }
    st->audio_cmd_timer = v380_loop_timer(loop, V380_CAM_AUDIO_CMD_DELAY_MS,
                                          V380_LK_AUDIO_CMD_TIMER, slot, 0u);
    if (st->audio_cmd_timer < 0) {
        st->audio_cmd_timer = -1;
        st->audio_cmd_left = 0u;
        v380_log(V380_LOG_WARN, V380_CAM_COMPONENT, "audio_cmd_timer_failed",
                 "camera=%s stream=%s", cam->cfg->name, quality_name(st));
    }
}

/* PRELOGIN_RX success path: the prelogin connection has just become the
 * control channel; the media login opens a new connection. */
static void start_media(v380_camera *cam, v380_camera_stream *st,
                        v380_loop *loop)
{
    /* The request carries the app's audio selector for parity only: the
     * camera streams audio whatever its value (docs/PROTOCOL.md 5). */
    v380_media_err mrc = v380_media_build_request(
        cam->cfg->id, st->ticket, (v380_stream_kind)st->quality, st->tx);
    if (mrc != V380_MEDIA_E_OK) {
        enter_backoff(cam, st, loop, "media_build");
        return;
    }
    st->tx_left = V380_MEDIA_REQ_SIZE;
    st->rx_len = 0;
    connect_next(cam, st, loop, V380_CAM_MEDIA_CONNECTING);
}

/* MEDIA_RX success path: re-key the media decryptor (when device_version > 30),
 * remember the negotiated parameters, and send cmd 303 immediately (no "go"
 * wait on the LAN path, docs/PROTOCOL.md section 5). */
static void handle_media_ok(v380_camera *cam, v380_camera_stream *st,
                            v380_loop *loop, const v380_media_response *resp)
{
    if (media_encrypted(st)) {
        if (st->media_ecb == NULL) {
            enter_backoff(cam, st, loop, "media_key");
            return;
        }
        uint8_t key[V380_CRYPTO_MEDIA_KEY_LEN];
        v380_crypto_err krc = v380_crypto_media_key(st->ticket, key);
        if (krc == V380_CRYPTO_OK) {
            krc = v380_crypto_ecb_set_key(st->media_ecb, key);
        }
        v380_crypto_zero(key, sizeof(key));
        if (krc != V380_CRYPTO_OK) {
            enter_backoff(cam, st, loop, "media_key");
            return;
        }
    }
    st->fps = resp->fps;
    st->width = resp->width;
    st->height = resp->height;
    st->max_packet = resp->max_packet;
    st->audio_freq_code = resp->audio_freq_code;
    st->audio_bits = resp->audio_bits;
    st->audio_channels = resp->audio_channels;
    /* The cmd 401 audio fields do not describe the payload; the frame type
     * does. Audio is offered once the handshake succeeded and the config
     * enables it, unless this camera turned out to use the 0x16 variant. */
    st->audio_enabled = cam->cfg->audio && !st->audio_unsupported;
    if (v380_media_build_start(st->tx) != V380_MEDIA_E_OK) {
        enter_backoff(cam, st, loop, "stream_build");
        return;
    }
    st->tx_left = V380_MEDIA_REQ_SIZE;
    st->rx_len = 0;
    st->state = V380_CAM_STREAM_TX;
    /* Keep OUT interest until the whole 256-byte start is written. */
    if (v380_loop_watch_set(loop, st->watch_slot, V380_LO_OUT) != 0) {
        enter_backoff(cam, st, loop, "watch_failed");
        return;
    }
    rearm_timer(cam, st, loop, V380_CAM_MEDIA_TIMEOUT_MS);
}

/* STREAM_TX done: the camera now sends media. Reset the frame parser for
 * the new session, arm the idle watchdog, and log the negotiated
 * parameters. */
static void enter_streaming(v380_camera *cam, v380_camera_stream *st,
                            v380_loop *loop)
{
    uint64_t now = monotonic_ms();
    if (linger_expired(st, now)) {
        enter_idle(cam, st, loop, "no_subscribers");
        return;
    }
    st->failures = 0;
    st->backoff_until_ms = 0u;
    v380_frame_parser_reset(&st->parser);
    st->frame_error_logged = false;
    st->h265_detected = false;
    st->audio_error_logged = false;
    st->legacy_audio_logged = false;
    st->other_video_logged = false;
    if (v380_loop_watch_set(loop, st->watch_slot, V380_LO_IN) != 0) {
        enter_backoff(cam, st, loop, "watch_failed");
        return;
    }
    rearm_timer(cam, st, loop, stream_timeout_ms(st, now));
    if (st->state != V380_CAM_STREAM_TX) {
        return; /* rearm_timer failed and entered the backoff */
    }
    st->stats.stream_ups++;
    st->state = V380_CAM_STREAMING;
    v380_log(V380_LOG_INFO, V380_CAM_COMPONENT, "stream_up",
             "camera=%s stream=%s width=%u height=%u fps=%u max_packet=%u "
             "audio=%u/%u/%u",
             cam->cfg->name, quality_name(st), st->width, st->height, st->fps,
             st->max_packet, st->audio_freq_code, st->audio_bits,
             st->audio_channels);
    arm_audio_cmd(cam, st, loop);
}

/* Handles a fully received cmd 1168 response. The parsed ticket/session are
 * copied into the stream state; the response struct is wiped before
 * return. */
static void handle_auth_response(v380_camera *cam, v380_camera_stream *st,
                                 v380_loop *loop)
{
    v380_auth_response resp;
    memset(&resp, 0, sizeof(resp));
    bool parsed = v380_auth_parse_response(st->rx, &resp) == V380_AUTH_E_OK;
    v380_auth_class cls =
        parsed ? v380_auth_classify(resp.result) : V380_AUTH_CLASS_OTHER;
    if (!parsed) {
        st->stats.auth_fail_other++;
        enter_backoff(cam, st, loop, "auth_bad_response");
    } else if (cls == V380_AUTH_CLASS_OTHER) {
        /* Camera-specific failure: bounded retry like network errors. */
        st->stats.auth_fail_other++;
        v380_log(V380_LOG_WARN, V380_CAM_COMPONENT, "auth_error",
                 "camera=%s stream=%s result=%u", cam->cfg->name,
                 quality_name(st), resp.result);
        enter_backoff(cam, st, loop, "auth_error");
    } else if (cls != V380_AUTH_CLASS_OK) {
        enter_auth_reject(cam, st, loop, &resp);
    } else {
        st->ticket = resp.ticket;
        st->session = resp.session;
        st->device_version = resp.device_version;
        st->audio_cap = resp.caps.audio;
        cam->caps_known = true;
        cam->ptz_cap = resp.caps.ptz;
        cam->ptz_type = resp.caps.ptz_type;
        /* close_socket wipes the response and secret buffers. The failure
         * counter survives: a camera that authenticates but fails a later
         * stage must still back off exponentially (reconnect backoff). */
        close_socket(cam, st, loop);
        v380_log(V380_LOG_INFO, V380_CAM_COMPONENT, "auth_ok",
                 "camera=%s stream=%s version=%u channels=%u audio=%d ptz=%d",
                 cam->cfg->name, quality_name(st),
                 (unsigned)resp.device_version, resp.caps.channels,
                 resp.caps.audio ? 1 : 0, resp.caps.ptz ? 1 : 0);
        start_prelogin(cam, st, loop);
    }
    v380_crypto_zero(&resp, sizeof(resp));
}

/* Handles a fully received cmd 477 response. Any result other than 1001 is
 * a camera-specific failure with a bounded retry. */
static void handle_prelogin_response(v380_camera *cam, v380_camera_stream *st,
                                     v380_loop *loop)
{
    uint32_t result = 0;
    bool parsed =
        v380_prelogin_parse_response(st->rx, &result) == V380_PRELOGIN_E_OK;
    if (!parsed) {
        enter_backoff(cam, st, loop, "prelogin_bad_response");
    } else if (result != V380_PRELOGIN_RESULT_OK) {
        v380_log(V380_LOG_WARN, V380_CAM_COMPONENT, "prelogin_error",
                 "camera=%s stream=%s result=%u", cam->cfg->name,
                 quality_name(st), result);
        enter_backoff(cam, st, loop, "prelogin_error");
    } else if (adopt_control(cam, st, loop)) {
        start_media(cam, st, loop);
    }
}

/* Handles a fully received (ack-classified) cmd 401 response. */
static void handle_media_response(v380_camera *cam, v380_camera_stream *st,
                                  v380_loop *loop,
                                  const v380_media_response *resp)
{
    if (resp->result != V380_MEDIA_RESULT_OK) {
        v380_log(V380_LOG_WARN, V380_CAM_COMPONENT, "media_error",
                 "camera=%s stream=%s result=%u", cam->cfg->name,
                 quality_name(st), resp->result);
        enter_backoff(cam, st, loop, "media_error");
        return;
    }
    handle_media_ok(cam, st, loop, resp);
}

/* AUTH_RX/PRELOGIN_RX: bounded drain loop until the fixed-size response
 * arrives, then dispatch to the stage handler. */
void drain_fixed(v380_camera *cam, v380_camera_stream *st, v380_loop *loop)
{
    bool auth = (st->state == V380_CAM_AUTH_RX);
    size_t total = auth ? V380_AUTH_RESP_SIZE : V380_PRELOGIN_RESP_SIZE;
    for (int i = 0; i < V380_CAM_MAX_READS_PER_WAKE; i++) {
        v380_net_err rc = v380_net_read(st->fd, st->rx, total, &st->rx_len);
        if (rc == V380_NET_WOULD_BLOCK) {
            return; /* drained for now */
        }
        if (rc != V380_NET_OK) {
            io_failed(cam, st, loop, rc);
            return;
        }
        if (st->rx_len >= total) {
            if (auth) {
                handle_auth_response(cam, st, loop);
            } else {
                handle_prelogin_response(cam, st, loop);
            }
            return;
        }
    }
    /* Cap reached with an incomplete response: wait for the next wake. */
}

/* MEDIA_RX: bounded drain loop; the optional 6-byte zero ack makes the
 * required length variable. Read at most 32 bytes first and extend to 38 only
 * when classification reports E_SHORT (possible 6-byte ack): the camera may
 * begin sending media immediately after resp401, even before cmd 303 is sent,
 * so a larger read would swallow the start of the stream (docs/PROTOCOL.md
 * sections 5 and 6). */
void drain_media(v380_camera *cam, v380_camera_stream *st, v380_loop *loop)
{
    for (int i = 0; i < V380_CAM_MAX_READS_PER_WAKE; i++) {
        size_t target = (st->rx_len < V380_MEDIA_RESP_SIZE)
                            ? V380_MEDIA_RESP_SIZE
                            : V380_MEDIA_MAX_RX;
        v380_net_err rc = v380_net_read(st->fd, st->rx, target, &st->rx_len);
        if (rc == V380_NET_WOULD_BLOCK) {
            return;
        }
        if (rc != V380_NET_OK) {
            io_failed(cam, st, loop, rc);
            return;
        }
        if (st->rx_len < V380_MEDIA_RESP_SIZE) {
            continue;
        }
        v380_media_response resp;
        size_t consumed = 0;
        v380_media_err mrc =
            v380_media_parse_response(st->rx, st->rx_len, &resp, &consumed);
        if (mrc == V380_MEDIA_E_SHORT) {
            if (st->rx_len < V380_MEDIA_MAX_RX) {
                continue; /* still waiting for the full response */
            }
            mrc = V380_MEDIA_E_PARSE;
        }
        if (mrc != V380_MEDIA_E_OK) {
            enter_backoff(cam, st, loop, "media_bad_response");
            return;
        }
        if (st->rx_len != (consumed + V380_MEDIA_RESP_SIZE)) {
            enter_backoff(cam, st, loop, "media_extra_bytes");
            return;
        }
        handle_media_response(cam, st, loop, &resp);
        return;
    }
}
