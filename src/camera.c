/* SPDX-License-Identifier: GPL-2.0-only */

/* Camera lifecycle, read-only views, event dispatch and shutdown. The
 * login state machine lives in camera_login.c, media I/O in camera_media.c
 * and PTZ in camera_ptz.c. Each configured quality runs independently:
 *
 * IDLE -> CONNECTING -> AUTH_TX -> AUTH_RX -> PRELOGIN_CONNECTING
 *    -> PRELOGIN_TX -> PRELOGIN_RX -> MEDIA_CONNECTING -> MEDIA_TX
 *    -> MEDIA_RX -> STREAM_TX -> STREAMING
 *      |       |      |       (any error)
 *      +-------------+------------+---------> BACKOFF -> CONNECTING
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

#include "camera_internal.h"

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

/* Monotonic milliseconds for frame timeouts, on_demand linger, and backoff. */
uint64_t monotonic_ms(void)
{
    struct timespec ts;
    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0) {
        return 0; /* monotonic clock cannot realistically fail once booted */
    }
    if (ts.tv_sec < 0) {
        return 0;
    }
    return ((uint64_t)ts.tv_sec * 1000u) + ((uint64_t)ts.tv_nsec / 1000000u);
}

const char *v380_camera_state_name(v380_cam_state state)
{
    if (state < V380_CAM_IDLE || state > V380_CAM_BACKOFF) {
        return "invalid";
    }
    return v380_cam_state_names[(size_t)state];
}

const char *v380_camera_name(const v380_camera *cam)
{
    if (cam == NULL || cam->cfg == NULL) {
        return "";
    }
    return cam->cfg->name;
}

void v380_camera_info_get(const v380_camera *cam, v380_camera_info *out)
{
    if (out == NULL) {
        return;
    }
    memset(out, 0, sizeof(*out));
    out->name = "";
    if (cam == NULL || cam->cfg == NULL) {
        return;
    }
    out->name = cam->cfg->name;
    out->caps_known = cam->caps_known;
    out->ptz_cap = cam->ptz_cap;
    out->ptz_moving = cam->ptz.moving;
    out->ptz_commands_total = cam->ptz.commands_total;
    out->ptz_dropped_total = cam->ptz.dropped_total;
}

void v380_stream_info_get(const v380_camera *cam, size_t qi,
                          v380_stream_info *out)
{
    if (out == NULL) {
        return;
    }
    memset(out, 0, sizeof(*out));
    if (cam == NULL || qi >= V380_STREAM_COUNT) {
        return;
    }
    const v380_camera_stream *st = &cam->streams[qi];
    out->configured = st->configured;
    out->streaming = (st->state == V380_CAM_STREAMING);
    out->audio_enabled = st->audio_enabled;
    if (st->configured) {
        out->audio_offered = (st->stats.stream_ups > 0u)
                                 ? st->audio_enabled
                                 : ((cam->cfg != NULL) && cam->cfg->audio &&
                                    !st->audio_unsupported);
    }
    out->h264_valid = st->h264.valid;
    out->fps = st->fps;
    out->width = st->width;
    out->height = st->height;
    out->h264 = st->h264;
    out->stats = st->stats;
    out->malformed = st->parser.malformed;
}

/* Releases the frame pipeline allocations of one stream; safe when they are
 * absent (unconfigured stream or a partially failed init). */
static void free_frame_pipeline(v380_camera_stream *st)
{
    if (st->media_ecb != NULL) {
        v380_crypto_ecb_free(st->media_ecb);
        st->media_ecb = NULL;
    }
    if (st->frame_buf != NULL) {
        free(st->frame_buf);
        st->frame_buf = NULL;
    }
    memset(&st->parser, 0, sizeof(st->parser));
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
    if (base == 0u) {
        return 0x9e3779b97f4a7c15ULL;
    }
    uint64_t pid = (uint64_t)(unsigned int)getpid();
    uint64_t cam_index = (uint64_t)index;
    uint64_t seed = base ^ (pid << 16u) ^ (cam_index * 0xbf58476d1ce4e5b9ULL);
    return (seed != 0u) ? seed : 0x9e3779b97f4a7c15ULL;
}

static uint64_t jitter_next(v380_camera *cam)
{
    if (cam->jitter_state == 0u) {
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
                     uint32_t index, bool on_demand,
                     const v380_camera_sink *sink)
{
    if (cam == NULL || cfg == NULL || cfg->name[0] == '\0' || sink == NULL ||
        sink->publish_frame == NULL || sink->publish_audio == NULL ||
        sink->stream_down == NULL) {
        return -EINVAL;
    }
    memset(cam, 0, sizeof(*cam));
    cam->cfg = cfg;
    cam->sink = sink;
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
        /* Startup-only allocation: the assembly buffer and the
         * AES context live for the whole process. */
        st->frame_buf = calloc(V380_FRAME_MAX_SIZE, 1);
        st->media_ecb = v380_crypto_ecb_new();
        if ((st->frame_buf == NULL) || (st->media_ecb == NULL)) {
            for (size_t k = 0; k < V380_STREAM_COUNT; k++) {
                free_frame_pipeline(&cam->streams[k]);
            }
            return -ENOMEM;
        }
        v380_frame_parser_init(&st->parser, st->frame_buf, V380_FRAME_MAX_SIZE);
    }
    return 0;
}

/* Base exponential backoff for consecutive network failures, capped at
 * V380_CAM_BACKOFF_MAX_MS: 1 s, 2 s, 4 s, 8 s, 16 s, then 30 s. The first
 * failure (failures == 1) uses the base delay, not twice it. */
uint32_t v380_camera_backoff_base_ms(uint32_t failures)
{
    if (failures < 1u) {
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
uint32_t jitter_delay(v380_camera *cam, uint32_t base_ms)
{
    if (base_ms <= 0u) {
        return base_ms;
    }
    uint32_t pct =
        V380_CAM_JITTER_LO +
        (uint32_t)(jitter_next(cam) % (uint64_t)V380_CAM_JITTER_SPAN);
    uint32_t delay = (base_ms / 100u) * pct;
    return (delay > 0u) ? delay : base_ms;
}

void v380_camera_on_timer(v380_camera *cam, size_t qi, v380_loop *loop)
{
    if (cam == NULL || loop == NULL || qi >= V380_STREAM_COUNT) {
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

void v380_camera_on_event(v380_camera *cam, size_t qi, v380_loop *loop,
                          uint32_t events)
{
    if (cam == NULL || loop == NULL || qi >= V380_STREAM_COUNT) {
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
    if (cam == NULL || loop == NULL) {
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
