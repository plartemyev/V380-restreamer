/* SPDX-License-Identifier: GPL-2.0-only */

/* libFuzzer harness for the camera read paths : drives v380_camera_on_event
 * over a socketpair in AUTH_RX, PRELOGIN_RX, MEDIA_RX and STREAMING. The first
 * input byte selects the state; the rest is fed to the media socket. The camera
 * pipeline is allocated once and reset between inputs so runs stay fast. Inputs
 * are arbitrary bytes; no real camera data is committed. Harness code is exempt
 * from the Power-of-Ten service rules. */

#include "v380/camera.h"
#include "v380/log.h"
#include "v380/ptz.h"

#include <arpa/inet.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

static v380_camera_config g_cfg;
static v380_camera g_cam;
static v380_loop *g_loop;
static bool g_ready;

static void close_and_cancel(v380_camera_stream *st)
{
    if (st->timer >= 0) {
        v380_loop_timer_cancel(g_loop, st->timer);
        st->timer = -1;
    }
    if (st->ctrl_timer >= 0) {
        v380_loop_timer_cancel(g_loop, st->ctrl_timer);
        st->ctrl_timer = -1;
    }
    if (st->audio_cmd_timer >= 0) {
        v380_loop_timer_cancel(g_loop, st->audio_cmd_timer);
        st->audio_cmd_timer = -1;
    }
    if (st->watch_slot >= 0) {
        v380_loop_unwatch(g_loop, st->watch_slot);
        st->watch_slot = -1;
    }
    if (st->ctrl_watch_slot >= 0) {
        v380_loop_unwatch(g_loop, st->ctrl_watch_slot);
        st->ctrl_watch_slot = -1;
    }
    if (st->fd >= 0) {
        (void)close(st->fd);
        st->fd = -1;
    }
    if (st->ctrl_fd >= 0) {
        (void)close(st->ctrl_fd);
        st->ctrl_fd = -1;
    }
}

static void reset_camera(void)
{
    if (g_cam.ptz_timer >= 0) {
        v380_loop_timer_cancel(g_loop, g_cam.ptz_timer);
        g_cam.ptz_timer = -1;
    }
    v380_ptz_queue_clear(&g_cam.ptz);
    g_cam.ptz_stream = -1;
    g_cam.ptz_active_cmd = V380_PTZ_STOP;
    g_cam.ptz_deadline_ms = 0u;
    g_cam.caps_known = false;
    g_cam.ptz_cap = false;
    for (size_t qi = 0u; qi < V380_STREAM_COUNT; qi++) {
        v380_camera_stream *st = &g_cam.streams[qi];
        close_and_cancel(st);
        st->state = V380_CAM_IDLE;
        st->rx_len = 0u;
        st->tx_left = 0u;
        st->failures = 0u;
        st->linger_deadline_ms = 0u;
        st->backoff_until_ms = 0u;
        st->audio_cmd_left = 0u;
        st->ctrl_tx_left = 0u;
        st->audio_enabled = true;
        st->audio_unsupported = false;
        st->device_version = 0u;
        st->ticket = 0u;
        st->session = 0u;
        st->frame_error_logged = false;
        st->h265_detected = false;
        st->audio_error_logged = false;
        st->legacy_audio_logged = false;
        st->other_video_logged = false;
        (void)memset(&st->h264, 0, sizeof(st->h264));
        (void)memset(&st->stats, 0, sizeof(st->stats));
        if (st->frame_buf != NULL) {
            v380_frame_parser_init(&st->parser, st->frame_buf,
                                   (size_t)V380_FRAME_MAX_SIZE);
        }
    }
}

static void sink_publish_frame(uint32_t camera_index, v380_stream_kind quality,
                               const uint8_t *au, size_t len,
                               const v380_h264_info *info, bool key_hint,
                               uint64_t capture_ms)
{
    (void)camera_index;
    (void)quality;
    (void)au;
    (void)len;
    (void)info;
    (void)key_hint;
    (void)capture_ms;
}

static void sink_publish_audio(uint32_t camera_index, v380_stream_kind quality,
                               const uint8_t *pcm, size_t packets,
                               uint64_t capture_ms)
{
    (void)camera_index;
    (void)quality;
    (void)pcm;
    (void)packets;
    (void)capture_ms;
}

static void sink_stream_down(uint32_t camera_index, v380_stream_kind quality)
{
    (void)camera_index;
    (void)quality;
}

static const v380_camera_sink g_camera_sink = {
    .publish_frame = sink_publish_frame,
    .publish_audio = sink_publish_audio,
    .stream_down = sink_stream_down,
};

static bool harness_init(void)
{
    if (g_ready) {
        return true;
    }
    v380_log_set_level(V380_LOG_ERROR);
    g_loop = v380_loop_new();
    if (g_loop == NULL) {
        return false;
    }
    (void)memset(&g_cfg, 0, sizeof(g_cfg));
    (void)memcpy(g_cfg.name, "fuzz", sizeof("fuzz"));
    g_cfg.id = 1u;
    g_cfg.ip_net = htonl(INADDR_LOOPBACK);
    g_cfg.port = 1u; /* connection attempts fail immediately */
    g_cfg.has_stream[V380_STREAM_SD] = true;
    g_cfg.audio = true;
    (void)memset(&g_cam, 0, sizeof(g_cam));
    g_cam.ptz_timer = -1;
    g_cam.ptz_stream = -1;
    if (v380_camera_init(&g_cam, &g_cfg, 0u, false, &g_camera_sink) != 0) {
        return false;
    }
    g_ready = true;
    reset_camera();
    return true;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    if ((data == NULL) || (size == 0u) || !harness_init()) {
        return 0;
    }
    reset_camera();
    v380_camera_stream *st = &g_cam.streams[V380_STREAM_SD];
    int sv[2] = { -1, -1 };
    if (socketpair(AF_UNIX, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0,
                   sv) != 0) {
        return 0;
    }
    unsigned selector = (unsigned)data[0] & 3u;
    static const v380_cam_state states[4] = {
        V380_CAM_AUTH_RX, V380_CAM_PRELOGIN_RX, V380_CAM_MEDIA_RX,
        V380_CAM_STREAMING,
    };
    st->state = states[selector];
    st->fd = sv[0];
    st->watch_slot =
        v380_loop_watch(g_loop, st->fd, V380_LK_CAMERA, 0u, V380_LO_IN);
    if (st->watch_slot < 0) {
        (void)close(sv[0]);
        (void)close(sv[1]);
        st->fd = -1;
        return 0;
    }
    const uint8_t *payload = data + 1;
    size_t len = size - 1u;
    size_t off = 0u;
    for (size_t step = 0u; (step < 1024u) && (off < len); step++) {
        ssize_t w = write(sv[1], payload + off, len - off);
        if (w <= 0) {
            break;
        }
        off += (size_t)w;
    }
    (void)close(sv[1]);
    v380_camera_on_event(&g_cam, V380_STREAM_SD, g_loop, V380_LO_IN);
    reset_camera();
    return 0;
}
