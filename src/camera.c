/* SPDX-License-Identifier: GPL-2.0-only */

/* Camera login state machine (PLAN.md sections 6.1, 8; M2). Each configured
 * quality runs independently:
 *
 *   IDLE -> CONNECTING -> AUTH_TX -> AUTH_RX -> PRELOGIN_CONNECTING
 *        -> PRELOGIN_TX -> PRELOGIN_RX -> MEDIA_CONNECTING -> MEDIA_TX
 *        -> MEDIA_RX -> STREAM_TX -> STREAMING
 *            |             |            |             (any error)
 *            +-------------+------------+---------> BACKOFF -> CONNECTING
 *
 * AUTH (1167/1168), PRELOGIN (377/477), and MEDIA LOGIN (301/401) each run
 * on their own TCP connection; the auth connection is closed before the
 * prelogin, and the prelogin connection then stays open as the stream's
 * control channel, carrying a heartbeat every ~3 s until the stream ends
 * (docs/PROTOCOL.md section 4). Once a stream is up, the app's
 * sound/audio-enable command follows cmd 303 on the media connection
 * (docs/PROTOCOL.md section 6). Network-class failures use exponential backoff
 * (1 s..30 s, +/-20% jitter); result codes 1011/1012/1018 are configuration
 * problems and use a minute-scale backoff with actionable log lines; other
 * 1168/477/401 results are camera-specific and retry with the bounded
 * network backoff. The failure counter resets only when a stream reaches
 * STREAMING, so a camera that accepts auth but fails prelogin or media login
 * still backs off exponentially instead of being retried in a tight loop.
 * Secrets (envelope, request copies, tickets) are zeroized and never logged. */

#include "v380/camera.h"

#include "v380/assert.h"
#include "v380/crypto.h"
#include "v380/log.h"
#include "v380/media_login.h"
#include "v380/prelogin.h"
#include "v380/service.h"

#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

#define V380_CAM_COMPONENT "camera"
/* Jitter window for every backoff delay: 80%..120% of the base value. */
#define V380_CAM_JITTER_LO 80u
#define V380_CAM_JITTER_SPAN 41u /* values in 0..40 -> 80..120 percent */
#define V380_CAM_MAX_READS_PER_WAKE 8
#define V380_CAM_CTRL_SINK_SIZE 256 /* bytes drained per control-channel wake */
#define V380_CAM_REASON_MAX 32

static const char *const v380_cam_state_names[] = {
    "idle",
    "connecting",
    "auth_tx",
    "auth_rx",
    "prelogin_connecting",
    "prelogin_tx",
    "prelogin_rx",
    "media_connecting",
    "media_tx",
    "media_rx",
    "stream_tx",
    "streaming",
    "backoff",
};

static void handle_auth_response(v380_camera *cam, v380_camera_stream *st,
                                 v380_loop *loop);
static void enter_streaming(v380_camera *cam, v380_camera_stream *st,
                            v380_loop *loop);

/* Monotonic milliseconds for frame timeouts, on_demand linger, and backoff. */
static uint64_t monotonic_ms(void)
{
    struct timespec ts;
    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0) {
        return 0; /* monotonic clock cannot realistically fail once booted */
    }
    if (!V380_ASSERT(ts.tv_sec >= 0)) {
        return 0;
    }
    return ((uint64_t)ts.tv_sec * 1000u) + ((uint64_t)ts.tv_nsec / 1000000u);
}

const char *v380_camera_state_name(v380_cam_state state)
{
    if (!V380_ASSERT((state >= V380_CAM_IDLE) && (state <= V380_CAM_BACKOFF))) {
        return "invalid";
    }
    return v380_cam_state_names[(size_t)state];
}

static const char *state_name(v380_cam_state state)
{
    return v380_camera_state_name(state);
}

/* True when an on_demand stream has zero subscribers and its linger grace
 * period has elapsed (or was never armed). */
static bool linger_expired(const v380_camera_stream *st, uint64_t now)
{
    if (!V380_ASSERT(st != NULL)) {
        return false;
    }
    return st->on_demand && (st->demand == 0u) &&
           ((st->linger_deadline_ms == 0u) || (now >= st->linger_deadline_ms));
}

/* Next timer delay while STREAMING: the 10 s idle watchdog, shortened to any
 * pending on_demand linger deadline when no subscribers remain. */
static uint32_t stream_timeout_ms(const v380_camera_stream *st, uint64_t now)
{
    if (!V380_ASSERT(st != NULL)) {
        return V380_CAM_STREAM_IDLE_MS;
    }
    if (!st->on_demand || (st->demand > 0u) || (st->linger_deadline_ms == 0u)) {
        return V380_CAM_STREAM_IDLE_MS;
    }
    uint64_t rem =
        (st->linger_deadline_ms > now) ? (st->linger_deadline_ms - now) : 0u;
    return (rem < (uint64_t)V380_CAM_STREAM_IDLE_MS) ? (uint32_t)rem
                                                     : V380_CAM_STREAM_IDLE_MS;
}

static const char *quality_name(const v380_camera_stream *st)
{
    if (!V380_ASSERT(st != NULL) ||
        !V380_ASSERT(st->quality < (uint8_t)V380_STREAM_COUNT)) {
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
    if (!V380_ASSERT(cam != NULL) || !V380_ASSERT(st != NULL) ||
        !V380_ASSERT(slot != NULL) ||
        !V380_ASSERT(st >= cam->streams) ||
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
static const char *timeout_reason(v380_cam_state state)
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

/* Media payloads are encrypted only for firmware version > 30; version 30 and
 * older send plaintext (docs/PROTOCOL.md section 7.3). */
static bool media_encrypted(const v380_camera_stream *st)
{
    if (!V380_ASSERT(st != NULL)) {
        return true;
    }
    return st->device_version > (uint8_t)V380_AUTH_PLAINTEXT_VERSION_MAX;
}

/* Zeroizes per-session auth secrets when a session ends or backs off
 * (docs/PROTOCOL.md section 12). */
static void wipe_session_secrets(v380_camera_stream *st)
{
    if (!V380_ASSERT(st != NULL)) {
        return;
    }
    v380_crypto_zero(&st->ticket, sizeof(st->ticket));
    v380_crypto_zero(&st->session, sizeof(st->session));
}

/* Releases the frame pipeline allocations of one stream; safe when they are
 * absent (unconfigured stream or a partially failed init). */
static void free_frame_pipeline(v380_camera_stream *st)
{
    if (!V380_ASSERT(st != NULL)) {
        return;
    }
    if (st->media_ecb != NULL) {
        v380_crypto_ecb_free(st->media_ecb);
        st->media_ecb = NULL;
    }
    if (st->frame_buf != NULL) {
        free(st->frame_buf);
        st->frame_buf = NULL;
    }
    (void)memset(&st->parser, 0, sizeof(st->parser));
}

/* Seeds the per-camera xorshift state once at startup from the wall clock,
 * process id and camera index; never zero (the all-zero state is a fixed
 * point of xorshift). */
static uint64_t seed_jitter(uint32_t index)
{
    struct timespec ts;
    uint64_t base = 0x9e3779b97f4a7c15ULL;
    if (clock_gettime(CLOCK_REALTIME, &ts) == 0) {
        uint64_t sec = (uint64_t)(unsigned int)ts.tv_sec;
        uint64_t nsec = (uint64_t)(unsigned int)ts.tv_nsec;
        base ^= (sec << 32u) ^ nsec;
    }
    if (!V380_ASSERT(base != 0u)) {
        return 0x9e3779b97f4a7c15ULL;
    }
    uint64_t pid = (uint64_t)(unsigned int)getpid();
    uint64_t cam_index = (uint64_t)index;
    uint64_t seed = base ^ (pid << 16u) ^ (cam_index * 0xbf58476d1ce4e5b9ULL);
    return (seed != 0u) ? seed : 0x9e3779b97f4a7c15ULL;
}

static uint64_t jitter_next(v380_camera *cam)
{
    if (!V380_ASSERT(cam != NULL) || !V380_ASSERT(cam->jitter_state != 0u)) {
        return 0u;
    }
    uint64_t x = cam->jitter_state;
    x ^= x >> 12u;
    x ^= x << 25u;
    x ^= x >> 27u;
    cam->jitter_state = x;
    return x * 0x2545f4914f6cdd1dULL;
}

int v380_camera_init(v380_camera *cam, const v380_camera_config *cfg,
                     uint32_t index, bool on_demand)
{
    if (!V380_ASSERT(cam != NULL) || !V380_ASSERT(cfg != NULL) ||
        !V380_ASSERT(cfg->name[0] != '\0')) {
        return -EINVAL;
    }
    (void)memset(cam, 0, sizeof(*cam));
    cam->cfg = cfg;
    cam->index = index;
    cam->ptz_timer = -1;
    cam->ptz_stream = -1;
    cam->jitter_state = seed_jitter(index);
    v380_ptz_queue_init(&cam->ptz);
    for (size_t qi = 0; qi < V380_STREAM_COUNT; qi++) {
        v380_camera_stream *st = &cam->streams[qi];
        st->quality = (uint8_t)qi;
        st->configured = cfg->has_stream[qi];
        st->on_demand = on_demand;
        st->fd = -1;
        st->watch_slot = -1;
        st->timer = -1;
        st->ctrl_fd = -1;
        st->ctrl_watch_slot = -1;
        st->ctrl_timer = -1;
        st->audio_cmd_timer = -1;
        st->state = V380_CAM_IDLE;
        if (!st->configured) {
            continue;
        }
        /* Startup-only allocation (rule 3): the assembly buffer and the
         * AES context live for the whole process. */
        st->frame_buf = calloc((size_t)V380_FRAME_MAX_SIZE, 1);
        st->media_ecb = v380_crypto_ecb_new();
        if ((st->frame_buf == NULL) || (st->media_ecb == NULL)) {
            for (size_t k = 0; k < V380_STREAM_COUNT; k++) {
                free_frame_pipeline(&cam->streams[k]);
            }
            return -ENOMEM;
        }
        v380_frame_parser_init(&st->parser, st->frame_buf,
                               (size_t)V380_FRAME_MAX_SIZE);
    }
    return 0;
}

/* Base exponential backoff for consecutive network failures, capped at
 * V380_CAM_BACKOFF_MAX_MS: 1 s, 2 s, 4 s, 8 s, 16 s, then 30 s. The first
 * failure (failures == 1) uses the base delay, not twice it. */
uint32_t v380_camera_backoff_base_ms(uint32_t failures)
{
    if (!V380_ASSERT(failures >= 1u)) {
        return V380_CAM_BACKOFF_MAX_MS;
    }
    uint32_t shift = failures - 1u;
    if (shift > 5u) {
        shift = 5u;
    }
    uint32_t base = V380_CAM_BACKOFF_BASE_MS << shift;
    return (base > V380_CAM_BACKOFF_MAX_MS) ? V380_CAM_BACKOFF_MAX_MS : base;
}

/* Applies +/-20% jitter to a base delay from the camera's xorshift PRNG.
 * The jitter has no security role, so it does not consume the CSPRNG and
 * has no RNG-failure path; the result stays inside 80..120% of the base. */
static uint32_t jitter_delay(v380_camera *cam, uint32_t base_ms)
{
    if (!V380_ASSERT(cam != NULL) || !V380_ASSERT(base_ms > 0u)) {
        return base_ms;
    }
    uint32_t pct =
        V380_CAM_JITTER_LO +
        (uint32_t)(jitter_next(cam) % (uint64_t)V380_CAM_JITTER_SPAN);
    uint32_t delay = (base_ms / 100u) * pct;
    return (delay > 0u) ? delay : base_ms;
}

/* Closes the control channel and cancels its heartbeat timer. Every session
 * teardown goes through close_socket(), so the control connection never
 * outlives the media session it belongs to (docs/PROTOCOL.md section 4). */
static void close_control(v380_camera *cam, v380_camera_stream *st,
                          v380_loop *loop)
{
    if (!V380_ASSERT(cam != NULL) || !V380_ASSERT(st != NULL) ||
        !V380_ASSERT(loop != NULL)) {
        return;
    }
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
    if (!V380_ASSERT(st != NULL) || !V380_ASSERT(loop != NULL)) {
        return;
    }
    if (st->audio_cmd_timer >= 0) {
        v380_loop_timer_cancel(loop, st->audio_cmd_timer);
        st->audio_cmd_timer = -1;
    }
    st->audio_cmd_left = 0;
}

/* Closes the control channel, the socket, and their timers; state decisions
 * stay with the callers. */
static void close_socket(v380_camera *cam, v380_camera_stream *st,
                         v380_loop *loop)
{
    if (!V380_ASSERT(cam != NULL) || !V380_ASSERT(st != NULL) ||
        !V380_ASSERT(loop != NULL)) {
        return;
    }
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
                     "camera=%s stream=%s", cam->cfg->name,
                     quality_name(st));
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
    if (!V380_ASSERT(cam != NULL) || !V380_ASSERT(st != NULL) ||
        !V380_ASSERT(loop != NULL) || !V380_ASSERT(event != NULL)) {
        return;
    }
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
                               const v380_camera_stream *st,
                               const char *reason)
{
    if (!V380_ASSERT(cam != NULL) || !V380_ASSERT(st != NULL) ||
        !V380_ASSERT(reason != NULL)) {
        return;
    }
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
    v380_service_stream_down(cam->index, (v380_stream_kind)st->quality);
}

/* Cancels any pending per-camera PTZ auto-stop timer. */
static void cancel_ptz_timer(v380_camera *cam, v380_loop *loop)
{
    if (!V380_ASSERT(cam != NULL) || !V380_ASSERT(loop != NULL)) {
        return;
    }
    if (cam->ptz_timer >= 0) {
        v380_loop_timer_cancel(loop, cam->ptz_timer);
        cam->ptz_timer = -1;
    }
}

/* Drops pending PTZ frames when the stream carrying them leaves STREAMING. */
static void detach_ptz_stream(v380_camera *cam, const v380_camera_stream *st,
                              v380_loop *loop)
{
    if (!V380_ASSERT(cam != NULL) || !V380_ASSERT(st != NULL) ||
        !V380_ASSERT(loop != NULL)) {
        return;
    }
    if (cam->ptz_stream == (int)st->quality) {
        cancel_ptz_timer(cam, loop);
        v380_ptz_queue_clear(&cam->ptz);
        cam->ptz_stream = -1;
        cam->ptz_active_cmd = V380_PTZ_STOP;
        cam->ptz_deadline_ms = 0u;
    }
}

/* Stops an on_demand stream cleanly and returns it to IDLE once no
 * subscribers remain and the linger period has elapsed. */
static void enter_idle(v380_camera *cam, v380_camera_stream *st,
                       v380_loop *loop, const char *reason)
{
    if (!V380_ASSERT(cam != NULL) || !V380_ASSERT(st != NULL) ||
        !V380_ASSERT(loop != NULL) || !V380_ASSERT(reason != NULL)) {
        return;
    }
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
static uint32_t backoff_timer_ms(const v380_camera_stream *st, uint64_t now,
                                 uint32_t delay_ms)
{
    if (!V380_ASSERT(st != NULL)) {
        return delay_ms;
    }
    if (!st->on_demand || (st->demand > 0u) || (st->linger_deadline_ms == 0u) ||
        (st->linger_deadline_ms >= st->backoff_until_ms)) {
        return delay_ms;
    }
    return (st->linger_deadline_ms > now)
               ? (uint32_t)(st->linger_deadline_ms - now)
               : 0u;
}

/* Network-class failure: exponential backoff with jitter. */
static void enter_backoff(v380_camera *cam, v380_camera_stream *st,
                          v380_loop *loop, const char *reason)
{
    if (!V380_ASSERT(cam != NULL) || !V380_ASSERT(st != NULL) ||
        !V380_ASSERT(loop != NULL) || !V380_ASSERT(reason != NULL)) {
        return;
    }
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
    if (!V380_ASSERT(cam != NULL) || !V380_ASSERT(st != NULL) ||
        !V380_ASSERT(loop != NULL) || !V380_ASSERT(resp != NULL)) {
        return;
    }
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
static void io_failed(v380_camera *cam, v380_camera_stream *st,
                      v380_loop *loop, v380_net_err rc)
{
    if (!V380_ASSERT(cam != NULL) || !V380_ASSERT(st != NULL) ||
        !V380_ASSERT(loop != NULL)) {
        return;
    }
    char reason[V380_CAM_REASON_MAX];
    (void)snprintf(reason, sizeof(reason), "%s_%s", phase_of(st->state),
                   (rc == V380_NET_EOF) ? "eof" : "read_error");
    enter_backoff(cam, st, loop, reason);
}

/* Opens a TCP connection for the next handshake stage (the request for that
 * stage is already laid out in st->tx when one is needed). */
static void connect_next(v380_camera *cam, v380_camera_stream *st,
                         v380_loop *loop, v380_cam_state next)
{
    if (!V380_ASSERT(cam != NULL) || !V380_ASSERT(st != NULL) ||
        !V380_ASSERT(loop != NULL) || !V380_ASSERT(st->fd < 0)) {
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
    st->watch_slot = v380_loop_watch(loop, fd, V380_LK_CAMERA, slot,
                                     V380_LO_OUT);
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
    if (!V380_ASSERT(cam != NULL) || !V380_ASSERT(loop != NULL) ||
        !V380_ASSERT(cam->cfg != NULL)) {
        return;
    }
    for (size_t qi = 0; qi < V380_STREAM_COUNT; qi++) {
        v380_camera_stream *st = &cam->streams[qi];
        if (st->configured && !st->on_demand && (st->state == V380_CAM_IDLE)) {
            connect_next(cam, st, loop, V380_CAM_CONNECTING);
        }
    }
}

/* Replaces the outstanding timer with a fresh timeout; used on every stage
 * transition that keeps the connection (docs/PROTOCOL.md section 11). */
static void rearm_timer(v380_camera *cam, v380_camera_stream *st,
                        v380_loop *loop, uint32_t timeout_ms)
{
    if (!V380_ASSERT(cam != NULL) || !V380_ASSERT(st != NULL) ||
        !V380_ASSERT(loop != NULL)) {
        return;
    }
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
    if (!V380_ASSERT(cam != NULL) || !V380_ASSERT(st != NULL) ||
        !V380_ASSERT(loop != NULL)) {
        return;
    }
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
    if (!V380_ASSERT(cam != NULL) || !V380_ASSERT(loop != NULL) ||
        !V380_ASSERT(cam->cfg != NULL) ||
        !V380_ASSERT(qi < V380_STREAM_COUNT)) {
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
    if (!V380_ASSERT(cam != NULL) || !V380_ASSERT(loop != NULL) ||
        !V380_ASSERT(cam->cfg != NULL) ||
        !V380_ASSERT(qi < V380_STREAM_COUNT)) {
        return;
    }
    v380_camera_stream *st = &cam->streams[qi];
    if (!st->configured || !st->on_demand || (st->demand > 0u)) {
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
static void on_connected(v380_camera *cam, v380_camera_stream *st,
                         v380_loop *loop)
{
    if (!V380_ASSERT(cam != NULL) || !V380_ASSERT(st != NULL) ||
        !V380_ASSERT(loop != NULL) || !V380_ASSERT(cam->cfg != NULL)) {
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
static void on_writable(v380_camera *cam, v380_camera_stream *st,
                        v380_loop *loop)
{
    if (!V380_ASSERT(cam != NULL) || !V380_ASSERT(st != NULL) ||
        !V380_ASSERT(loop != NULL)) {
        return;
    }
    size_t total = tx_total(st->state);
    if (!V380_ASSERT(total > 0) || !V380_ASSERT(st->tx_left <= total)) {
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
 * event kind and gains the periodic heartbeat timer. close_socket() no longer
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
    st->ctrl_watch_slot =
        v380_loop_watch(loop, st->ctrl_fd, V380_LK_CAMERA_CTRL, slot,
                        V380_LO_IN);
    st->ctrl_timer = -1;
    if (st->ctrl_watch_slot < 0) {
        st->ctrl_watch_slot = -1;
        enter_backoff(cam, st, loop, "ctrl_watch_failed");
        return false;
    }
    st->ctrl_timer = v380_loop_timer(loop, V380_CAM_CTRL_FIRST_MS,
                                     V380_LK_CTRL_TIMER, slot,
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
    size_t off = (size_t)V380_PRELOGIN_CTRL_FRAME_SIZE - before;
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
    if (!V380_ASSERT(cam != NULL) || !V380_ASSERT(loop != NULL) ||
        !V380_ASSERT(qi < V380_STREAM_COUNT)) {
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
    if (((events & V380_LO_IN) != 0) && !ctrl_drain(cam, st, loop)) {
        return;
    }
    if ((events & V380_LO_OUT) != 0) {
        ctrl_flush(cam, st, loop);
    }
}

void v380_camera_on_ctrl_timer(v380_camera *cam, size_t qi, v380_loop *loop)
{
    if (!V380_ASSERT(cam != NULL) || !V380_ASSERT(loop != NULL) ||
        !V380_ASSERT(qi < V380_STREAM_COUNT)) {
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
static bool audio_cmd_in_flight(const v380_camera_stream *st)
{
    if (!V380_ASSERT(st != NULL)) {
        return false;
    }
    return (st->audio_cmd_left > 0u) &&
           (st->audio_cmd_left < (size_t)V380_MEDIA_CMD_SIZE);
}

/* True while the audio-enable command is due (its timer fired) or partly
 * written; the media-socket writer must finish it before a PTZ frame. */
static bool audio_cmd_ready(const v380_camera_stream *st)
{
    if (!V380_ASSERT(st != NULL)) {
        return false;
    }
    return (st->audio_cmd_left > 0u) && (st->audio_cmd_timer < 0);
}

/* True while a PTZ frame has bytes already on the wire on this stream. */
static bool ptz_frame_in_flight(const v380_camera *cam,
                                const v380_camera_stream *st)
{
    if (!V380_ASSERT(cam != NULL) || !V380_ASSERT(st != NULL)) {
        return false;
    }
    return (cam->ptz_stream == (int)st->quality) &&
           (cam->ptz.tx_off > 0u) && (cam->ptz.tx_off < cam->ptz.tx_len);
}

/* Writes the queued sound/audio-enable command onto the media connection. A
 * partial write keeps OUT interest until the frame is complete, after which
 * only a peer close is watched again (PTZ frames pending on the same socket
 * keep their own OUT interest); a write error is a lost media connection
 * like any other send failure. A partially written PTZ frame owns the wire
 * until the next OUT wake resumes it, so this writer waits. */
static void flush_audio_cmd(v380_camera *cam, v380_camera_stream *st,
                            v380_loop *loop)
{
    if (!V380_ASSERT(cam != NULL) || !V380_ASSERT(st != NULL)) {
        return;
    }
    if (ptz_frame_in_flight(cam, st)) {
        return; /* the PTZ writer resumes its frame first */
    }
    size_t off = (size_t)V380_MEDIA_CMD_SIZE - st->audio_cmd_left;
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
    if (!ptz_waiting && (st->watch_slot >= 0)) {
        if (v380_loop_watch_set(loop, st->watch_slot, V380_LO_IN) != 0) {
            enter_backoff(cam, st, loop, "watch_failed");
        }
    }
}

void v380_camera_on_audio_cmd_timer(v380_camera *cam, size_t qi,
                                    v380_loop *loop)
{
    if (!V380_ASSERT(cam != NULL) || !V380_ASSERT(loop != NULL) ||
        !V380_ASSERT(qi < V380_STREAM_COUNT)) {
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
    st->audio_cmd_timer =
        v380_loop_timer(loop, V380_CAM_AUDIO_CMD_DELAY_MS,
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
        if (!V380_ASSERT(st->media_ecb != NULL)) {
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
             cam->cfg->name, quality_name(st), st->width, st->height,
             st->fps, st->max_packet, st->audio_freq_code, st->audio_bits,
             st->audio_channels);
    arm_audio_cmd(cam, st, loop);
}

/* Handles a fully received cmd 1168 response. The parsed ticket/session are
 * copied into the stream state; the response struct is wiped before
 * return. */
static void handle_auth_response(v380_camera *cam, v380_camera_stream *st,
                                 v380_loop *loop)
{
    if (!V380_ASSERT(cam != NULL) || !V380_ASSERT(st != NULL) ||
        !V380_ASSERT(loop != NULL)) {
        return;
    }
    v380_auth_response resp;
    (void)memset(&resp, 0, sizeof(resp));
    bool parsed = v380_auth_parse_response(st->rx, &resp) == V380_AUTH_E_OK;
    v380_auth_class cls = parsed ? v380_auth_classify(resp.result)
                                 : V380_AUTH_CLASS_OTHER;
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
        /* close_socket() wipes the response and secret buffers. The failure
         * counter survives: a camera that authenticates but fails a later
         * stage must still back off exponentially (PLAN.md section 6.1). */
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
static void handle_prelogin_response(v380_camera *cam,
                                     v380_camera_stream *st, v380_loop *loop)
{
    if (!V380_ASSERT(cam != NULL) || !V380_ASSERT(st != NULL) ||
        !V380_ASSERT(loop != NULL)) {
        return;
    }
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
    if (!V380_ASSERT(cam != NULL) || !V380_ASSERT(st != NULL) ||
        !V380_ASSERT(loop != NULL) || !V380_ASSERT(resp != NULL)) {
        return;
    }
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
static void drain_fixed(v380_camera *cam, v380_camera_stream *st,
                        v380_loop *loop)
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
 * sections 5 and 6, PLAN.md section 6.1). */
static void drain_media(v380_camera *cam, v380_camera_stream *st,
                        v380_loop *loop)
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
        v380_media_err mrc = v380_media_parse_response(st->rx, st->rx_len,
                                                       &resp, &consumed);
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
        if (!V380_ASSERT(st->rx_len == (consumed + V380_MEDIA_RESP_SIZE))) {
            enter_backoff(cam, st, loop, "media_extra_bytes");
            return;
        }
        handle_media_response(cam, st, loop, &resp);
        return;
    }
}

/* Logs the first frame drop of a streaming session; further drops are
 * counted only, to keep a broken camera from flooding the log (PLAN.md
 * section 15). count_video distinguishes video-pipeline drops from fragment
 * parser drops (already counted on st->parser). */
static void frame_dropped(v380_camera *cam, v380_camera_stream *st,
                          const char *reason, bool count_video)
{
    if (!V380_ASSERT(cam != NULL) || !V380_ASSERT(st != NULL) ||
        !V380_ASSERT(reason != NULL)) {
        return;
    }
    if (count_video) {
        st->stats.video_dropped++;
    }
    if (st->frame_error_logged) {
        return;
    }
    st->frame_error_logged = true;
    v380_log(V380_LOG_WARN, V380_CAM_COMPONENT, "frame_dropped",
             "camera=%s stream=%s reason=%s", cam->cfg->name,
             quality_name(st), reason);
}

/* Caches the parameter sets, then hands a validated access unit to the
 * frame bus: the RTSP subscribers of this stream (no-op without a running
 * service). The unit is published whole or dropped at each client; the
 * buffer is reused by the next frame afterwards. */
static void publish_video(v380_camera *cam, v380_camera_stream *st,
                          const v380_frame *fr, const v380_h264_info *info,
                          uint64_t now_ms)
{
    if (!V380_ASSERT(cam != NULL) || !V380_ASSERT(st != NULL) ||
        !V380_ASSERT((fr != NULL) && (fr->data != NULL)) ||
        !V380_ASSERT(info != NULL)) {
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
    v380_service_publish_frame(cam->index, (v380_stream_kind)st->quality, au,
                               au_len, info, fr->type == V380_FRAME_TYPE_I,
                               st->video_ts_ms);
}

/* Processes one assembled video frame: skip the media header, decrypt with
 * the 64/80-byte stride when device_version > 30, validate H.264 Annex-B, and
 * update the SPS/PPS cache. The camera timestamp of the media header places
 * the unit on the stream's RTP timeline (docs/PROTOCOL.md section 7.2,
 * PLAN.md section 11.4). */
static void handle_video_frame(v380_camera *cam, v380_camera_stream *st,
                               const v380_frame *fr, uint64_t now_ms)
{
    if (!V380_ASSERT(cam != NULL) || !V380_ASSERT(st != NULL) ||
        !V380_ASSERT(fr != NULL)) {
        return;
    }
    if (fr->len <= (size_t)V380_FRAME_MEDIA_HEADER_SIZE) {
        frame_dropped(cam, st, "media_short", true);
        return;
    }
    if (media_encrypted(st)) {
        v380_frame_err drc =
            v380_frame_decrypt(st->media_ecb, fr->data, fr->len);
        if (drc != V380_FRAME_OK) {
            frame_dropped(cam, st,
                          (drc == V380_FRAME_E_CRYPTO) ? "decrypt"
                                                       : "media_short",
                          true);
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
    if (!V380_ASSERT(cam != NULL) || !V380_ASSERT(st != NULL) ||
        !V380_ASSERT(reason != NULL)) {
        return;
    }
    st->stats.audio_dropped++;
    if (st->audio_error_logged) {
        return;
    }
    st->audio_error_logged = true;
    v380_log(V380_LOG_WARN, V380_CAM_COMPONENT, "audio_dropped",
             "camera=%s stream=%s reason=%s", cam->cfg->name,
             quality_name(st), reason);
}

/* Processes one assembled type-0x1a frame: a contiguous AES run behind the
 * media header (when device_version > 30), then the frame bus to the RTSP
 * subscribers. */
static void handle_audio_frame(v380_camera *cam, v380_camera_stream *st,
                               const v380_frame *fr)
{
    if (!V380_ASSERT(cam != NULL) || !V380_ASSERT(st != NULL) ||
        !V380_ASSERT(fr != NULL)) {
        return;
    }
    v380_audio_frame audio;
    v380_audio_err rc =
        media_encrypted(st)
            ? v380_audio_decode(st->media_ecb, fr->data, fr->len, &audio)
            : v380_audio_decode_plain(fr->data, fr->len, &audio);
    if (rc != V380_AUDIO_OK) {
        const char *reason = (rc == V380_AUDIO_E_OVERSIZE)  ? "oversize"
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
                 audio.packets * (size_t)V380_AUDIO_PACKET_BYTES, audio.packets,
                 (unsigned long long)st->audio_ts_ms);
    }
    v380_service_publish_audio(cam->index, (v380_stream_kind)st->quality,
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
    if (!V380_ASSERT(cam != NULL) || !V380_ASSERT(st != NULL) ||
        !V380_ASSERT((kind == V380_FRAME_KIND_VIDEO_OTHER) ||
                     (kind == V380_FRAME_KIND_AUDIO_LEGACY))) {
        return; /* control traffic is not an error */
    }
    bool legacy = (kind == V380_FRAME_KIND_AUDIO_LEGACY);
    if (legacy) {
        st->stats.audio_unsupported++;
    } else {
        st->stats.codec_unsupported++;
    }
    bool logged =
        legacy ? st->legacy_audio_logged : st->other_video_logged;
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
    if (!V380_ASSERT(cam != NULL) || !V380_ASSERT(st != NULL) ||
        !V380_ASSERT(fr != NULL)) {
        return;
    }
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
    uint64_t drops_before = st->parser.malformed + st->parser.oversize +
                            st->parser.timed_out;
    size_t off = 0;
    for (size_t step = 0; (off < st->rx_len) &&
                          (step < (size_t)V380_CAM_RX_SIZE) &&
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
static void on_readable(v380_camera *cam, v380_camera_stream *st,
                        v380_loop *loop)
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

void v380_camera_on_timer(v380_camera *cam, size_t qi, v380_loop *loop)
{
    if (!V380_ASSERT(cam != NULL) || !V380_ASSERT(loop != NULL) ||
        !V380_ASSERT(qi < V380_STREAM_COUNT)) {
        return;
    }
    v380_camera_stream *st = &cam->streams[qi];
    st->timer = -1; /* the fired handle is spent */
    if (st->state == V380_CAM_IDLE) {
        return; /* nothing outstanding */
    }
    uint64_t now = monotonic_ms();
    if (linger_expired(st, now)) {
        enter_idle(cam, st, loop, "no_subscribers");
        return;
    }
    if (st->state == V380_CAM_BACKOFF) {
        if (now < st->backoff_until_ms) {
            uint32_t rem = (uint32_t)(st->backoff_until_ms - now);
            rearm_timer(cam, st, loop, backoff_timer_ms(st, now, rem));
            return;
        }
        st->backoff_until_ms = 0u;
        connect_next(cam, st, loop, V380_CAM_CONNECTING);
        return;
    }
    enter_backoff(cam, st, loop, timeout_reason(st->state));
}

/* Picks an active STREAMING quality index on cam, or -1 when none streams. */
static int find_streaming_quality(const v380_camera *cam)
{
    if (!V380_ASSERT(cam != NULL)) {
        return -1;
    }
    for (size_t qi = 0; qi < V380_STREAM_COUNT; qi++) {
        const v380_camera_stream *st = &cam->streams[qi];
        if ((st->state == V380_CAM_STREAMING) && (st->fd >= 0)) {
            return (int)qi;
        }
    }
    return -1;
}

/* Flushes queued 16-byte PTZ command frames onto the active media socket. */
static void flush_ptz(v380_camera *cam, v380_loop *loop)
{
    if (!V380_ASSERT(cam != NULL) || !V380_ASSERT(loop != NULL)) {
        return;
    }
    int qi = cam->ptz_stream;
    if ((qi < 0) || (qi >= (int)V380_STREAM_COUNT) ||
        (cam->streams[qi].state != V380_CAM_STREAMING) ||
        (cam->streams[qi].fd < 0)) {
        qi = find_streaming_quality(cam);
        cam->ptz_stream = qi;
    }
    if (qi < 0) {
        cancel_ptz_timer(cam, loop);
        v380_ptz_queue_clear(&cam->ptz);
        return;
    }
    v380_camera_stream *st = &cam->streams[qi];
    if (audio_cmd_in_flight(st)) {
        return; /* the audio-enable writer resumes its frame first */
    }
    for (uint32_t step = 0u; step <= V380_PTZ_QUEUE_DEPTH; step++) {
        if (!v380_ptz_queue_prepare_tx(&cam->ptz)) {
            break;
        }
        size_t rem = cam->ptz.tx_len - cam->ptz.tx_off;
        size_t before = rem;
        v380_net_err rc =
            v380_net_write(st->fd, cam->ptz.tx_buf + cam->ptz.tx_off, &rem);
        v380_ptz_queue_advance_tx(&cam->ptz, before - rem);
        if (rc == V380_NET_WOULD_BLOCK) {
            if (v380_loop_watch_set(loop, st->watch_slot,
                                    V380_LO_IN | V380_LO_OUT) != 0) {
                enter_backoff(cam, st, loop, "watch_failed");
            }
            return;
        }
        if (rc != V380_NET_OK) {
            enter_backoff(cam, st, loop, "ptz_send_failed");
            return;
        }
    }
    if (!v380_ptz_queue_has_pending(&cam->ptz) && !audio_cmd_ready(st) &&
        (st->watch_slot >= 0)) {
        if (v380_loop_watch_set(loop, st->watch_slot, V380_LO_IN) != 0) {
            enter_backoff(cam, st, loop, "watch_failed");
        }
    }
}

/* Arms the timer that advances the active move; tick_ms is the time to its
 * next repeat or to the final stop. Returns false when no timer is free. */
static bool arm_ptz_tick(v380_camera *cam, v380_loop *loop, uint32_t tick_ms)
{
    int h = v380_loop_timer(loop, tick_ms, V380_LK_PTZ_TIMER, cam->index, 0u);
    if (h < 0) {
        v380_log(V380_LOG_WARN, V380_CAM_COMPONENT, "ptz_timer_failed",
                 "camera=%s errno=%d", cam->cfg->name, -h);
        return false;
    }
    cam->ptz_timer = h;
    return true;
}

/* Makes cmd the active move for hold_ms and arms its first repeat tick
 * (docs/PROTOCOL.md section 9: movement is driven by repeated frames).
 * Returns false when the timer cannot be armed. */
static bool start_ptz_move(v380_camera *cam, v380_loop *loop,
                           v380_ptz_cmd cmd, uint32_t hold_ms, uint64_t now)
{
    cam->ptz_active_cmd = cmd;
    cam->ptz_deadline_ms = now + (uint64_t)hold_ms;
    uint32_t tick =
        (hold_ms < V380_PTZ_REPEAT_MS) ? hold_ms : V380_PTZ_REPEAT_MS;
    return arm_ptz_tick(cam, loop, tick);
}

v380_ptz_err v380_camera_ptz_move(v380_camera *cam, v380_loop *loop,
                                  v380_ptz_cmd cmd, uint32_t stop_ms)
{
    if (!V380_ASSERT(cam != NULL) || !V380_ASSERT(loop != NULL) ||
        !V380_ASSERT(cam->cfg != NULL) ||
        !V380_ASSERT((cmd >= V380_PTZ_STOP) && (cmd < V380_PTZ_CMD_COUNT))) {
        return V380_PTZ_E_PARAM;
    }
    int qi = find_streaming_quality(cam);
    if (qi < 0) {
        return V380_PTZ_E_NO_STREAM;
    }
    if (!cam->ptz_cap) {
        return V380_PTZ_E_UNSUPPORTED;
    }
    uint32_t hold = (stop_ms == 0u) ? V380_PTZ_STOP_DEFAULT_MS : stop_ms;
    if (hold < V380_PTZ_STOP_MIN_MS) {
        hold = V380_PTZ_STOP_MIN_MS;
    } else if (hold > V380_PTZ_STOP_MAX_MS) {
        hold = V380_PTZ_STOP_MAX_MS;
    }
    if (cam->cfg->ptz_step) {
        hold = V380_PTZ_STEP_MS; /* one press, one short step */
    }
    uint64_t now = monotonic_ms();
    v380_ptz_err rc = v380_ptz_queue_push(&cam->ptz, cmd, now);
    if (rc != V380_PTZ_OK) {
        return rc;
    }
    if (cam->ptz_stream < 0) {
        cam->ptz_stream = qi;
    }
    cancel_ptz_timer(cam, loop);
    bool moving = false;
    if (cmd != V380_PTZ_STOP) {
        moving = start_ptz_move(cam, loop, cmd, hold, now);
    }
    if (!moving) {
        /* An explicit stop is already queued. A move whose timer could not be
         * armed must not start, because nothing would end it: the neutral
         * frame takes the place of the direction frame still in the queue. */
        cam->ptz_active_cmd = V380_PTZ_STOP;
        cam->ptz_deadline_ms = 0u;
        if (cmd != V380_PTZ_STOP) {
            v380_ptz_queue_push_autostop(&cam->ptz);
        }
    }
    v380_log(V380_LOG_INFO, V380_CAM_COMPONENT, "ptz_cmd",
             "camera=%s cmd=%s stop_ms=%u", cam->cfg->name,
             v380_ptz_cmd_name(cmd), (cmd == V380_PTZ_STOP) ? 0u : hold);
    flush_ptz(cam, loop);
    return V380_PTZ_OK;
}

v380_ptz_err v380_camera_ptz_stop(v380_camera *cam, v380_loop *loop)
{
    if (!V380_ASSERT(cam != NULL) || !V380_ASSERT(loop != NULL)) {
        return V380_PTZ_E_PARAM;
    }
    return v380_camera_ptz_move(cam, loop, V380_PTZ_STOP, 0u);
}

void v380_camera_on_ptz_timer(v380_camera *cam, v380_loop *loop)
{
    if (!V380_ASSERT(cam != NULL) || !V380_ASSERT(loop != NULL)) {
        return;
    }
    cam->ptz_timer = -1; /* the fired handle is spent */
    if (find_streaming_quality(cam) < 0) {
        v380_ptz_queue_clear(&cam->ptz);
        cam->ptz_stream = -1;
        cam->ptz_active_cmd = V380_PTZ_STOP;
        cam->ptz_deadline_ms = 0u;
        return;
    }
    uint64_t now = monotonic_ms();
    if ((cam->ptz_active_cmd != V380_PTZ_STOP) &&
        (now < cam->ptz_deadline_ms)) {
        uint64_t rem = cam->ptz_deadline_ms - now;
        uint32_t tick = (rem < (uint64_t)V380_PTZ_REPEAT_MS)
                            ? (uint32_t)rem
                            : V380_PTZ_REPEAT_MS;
        if (arm_ptz_tick(cam, loop, tick)) {
            v380_ptz_queue_push_repeat(&cam->ptz, cam->ptz_active_cmd);
            flush_ptz(cam, loop);
            return;
        }
        /* No timer is left to end the move: stop it now. */
    }
    cam->ptz_active_cmd = V380_PTZ_STOP;
    cam->ptz_deadline_ms = 0u;
    v380_ptz_queue_push_autostop(&cam->ptz);
    flush_ptz(cam, loop);
}

/* Media-socket writability while STREAMING: finish whichever 16-byte frame
 * already has bytes on the wire before starting the other writer; a due
 * audio-enable command precedes new PTZ frames, and a queued PTZ timer frame
 * is not delayed by an audio command still waiting for its 300 ms delay. */
static void on_streaming_writable(v380_camera *cam, v380_camera_stream *st,
                                  size_t qi, v380_loop *loop)
{
    if (!V380_ASSERT(cam != NULL) || !V380_ASSERT(st != NULL) ||
        !V380_ASSERT(loop != NULL)) {
        return;
    }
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

void v380_camera_on_event(v380_camera *cam, size_t qi, v380_loop *loop,
                          uint32_t events)
{
    if (!V380_ASSERT(cam != NULL) || !V380_ASSERT(loop != NULL) ||
        !V380_ASSERT(qi < V380_STREAM_COUNT)) {
        return;
    }
    v380_camera_stream *st = &cam->streams[qi];
    if ((events & V380_LO_ERROR) != 0) {
        if (st->state == V380_CAM_CONNECTING) {
            /* The asynchronous connect failed (e.g. ECONNREFUSED reported
             * through SO_ERROR); classify it precisely. */
            enter_backoff(cam, st, loop, "connect_failed");
            return;
        }
        if ((st->state == V380_CAM_BACKOFF) || (st->state == V380_CAM_IDLE)) {
            return; /* socket already closed by the state transition */
        }
        enter_backoff(cam, st, loop, "connection_lost");
        return;
    }
    switch (st->state) {
    case V380_CAM_CONNECTING:
    case V380_CAM_PRELOGIN_CONNECTING:
    case V380_CAM_MEDIA_CONNECTING:
        if ((events & V380_LO_OUT) != 0) {
            on_connected(cam, st, loop);
        }
        break;
    case V380_CAM_AUTH_TX:
    case V380_CAM_PRELOGIN_TX:
    case V380_CAM_MEDIA_TX:
    case V380_CAM_STREAM_TX:
        if ((events & V380_LO_OUT) != 0) {
            on_writable(cam, st, loop);
        } else if ((events & V380_LO_IN) != 0) {
            /* Peer closed while the request was still being written. */
            io_failed(cam, st, loop, V380_NET_EOF);
        }
        break;
    case V380_CAM_AUTH_RX:
    case V380_CAM_PRELOGIN_RX:
    case V380_CAM_MEDIA_RX:
        if ((events & V380_LO_IN) != 0) {
            on_readable(cam, st, loop);
        }
        break;
    case V380_CAM_STREAMING:
        if ((events & V380_LO_IN) != 0) {
            on_readable(cam, st, loop);
        }
        if ((st->state == V380_CAM_STREAMING) &&
            ((events & V380_LO_OUT) != 0)) {
            on_streaming_writable(cam, st, qi, loop);
        }
        break;
    case V380_CAM_IDLE:
    case V380_CAM_BACKOFF:
    default:
        break; /* no socket in these states */
    }
}

void v380_camera_shutdown(v380_camera *cam, v380_loop *loop)
{
    if (!V380_ASSERT(cam != NULL) || !V380_ASSERT(loop != NULL)) {
        return;
    }
    cancel_ptz_timer(cam, loop);
    v380_ptz_queue_clear(&cam->ptz);
    cam->ptz_stream = -1;
    for (size_t qi = 0; qi < V380_STREAM_COUNT; qi++) {
        v380_camera_stream *st = &cam->streams[qi];
        close_socket(cam, st, loop);
        st->state = V380_CAM_IDLE;
        wipe_session_secrets(st);
        v380_crypto_zero(st->envelope, sizeof(st->envelope));
        v380_crypto_zero(st->tx, sizeof(st->tx));
        free_frame_pipeline(st);
    }
}
