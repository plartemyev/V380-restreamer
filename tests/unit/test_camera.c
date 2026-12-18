/* SPDX-License-Identifier: GPL-2.0-only */

/* Camera backoff unit tests : the base delay
 * sequence is 1 s, 2 s, 4 s, 8 s, 16 s, then the 30 s cap. The state machine
 * adds +/-20% jitter on top; this test pins the documented base. */

#include "test_util.h"
#include "v380/camera.h"

#include <arpa/inet.h>
#include <errno.h>
#include <netinet/in.h>
#include <string.h>
#include <sys/socket.h>
#include <time.h>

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

static int backoff_sequence(void)
{
    static const uint32_t expected[] = {
        V380_CAM_BACKOFF_BASE_MS,        /* 1 s */
        V380_CAM_BACKOFF_BASE_MS * 2u,   /* 2 s */
        V380_CAM_BACKOFF_BASE_MS * 4u,   /* 4 s */
        V380_CAM_BACKOFF_BASE_MS * 8u,   /* 8 s */
        V380_CAM_BACKOFF_BASE_MS * 16u,  /* 16 s */
        V380_CAM_BACKOFF_MAX_MS,         /* 30 s (32 s capped) */
        V380_CAM_BACKOFF_MAX_MS,         /* stays capped */
    };
    for (size_t i = 0; i < (sizeof(expected) / sizeof(expected[0])); i++) {
        uint32_t failures = (uint32_t)i + 1u;
        CHECK(v380_camera_backoff_base_ms(failures) == expected[i]);
    }
    CHECK(v380_camera_backoff_base_ms(UINT32_MAX) ==
          V380_CAM_BACKOFF_MAX_MS);
    /* Failure count 0 is a programming error and recovers to the cap. */
    CHECK(v380_camera_backoff_base_ms(0u) == V380_CAM_BACKOFF_MAX_MS);
    return 0;
}

static void fill_camera_config(v380_camera_config *cfg)
{
    (void)memset(cfg, 0, sizeof(*cfg));
    (void)memcpy(cfg->name, "front", sizeof("front"));
    cfg->id = 1u;
    cfg->ip_net = htonl(INADDR_LOOPBACK);
    cfg->port = 1u; /* refusal or a pending connect: either way no timer */
    cfg->has_stream[V380_STREAM_SD] = true;
}

/* Drives the timeout transition directly: every stage from CONNECTING
 * through STREAMING must enter BACKOFF and arm the retry timer. */
static int timer_enters_backoff(v380_cam_state state)
{
    v380_loop *l = v380_loop_new();
    CHECK(l != NULL);
    v380_camera_config cfg;
    fill_camera_config(&cfg);
    v380_camera cam;
    CHECK(v380_camera_init(&cam, &cfg, 0u, false, &g_camera_sink) == 0);
    cam.streams[0].state = state;
    cam.streams[0].timer = -1; /* the fired handle is spent */
    struct timespec before;
    CHECK(clock_gettime(CLOCK_MONOTONIC, &before) == 0);
    uint64_t seed_before = cam.jitter_state;
    v380_camera_on_timer(&cam, 0u, l);
    CHECK(cam.streams[0].state == V380_CAM_BACKOFF);
    CHECK(cam.streams[0].timer >= 0);
    CHECK(cam.jitter_state != seed_before);
    struct timespec after;
    CHECK(clock_gettime(CLOCK_MONOTONIC, &after) == 0);
    uint64_t now_ms =
        ((uint64_t)after.tv_sec * 1000u) + ((uint64_t)after.tv_nsec / 1000000u);
    uint64_t start_ms = ((uint64_t)before.tv_sec * 1000u) +
                        ((uint64_t)before.tv_nsec / 1000000u);
    /* First failure base is 1 s; jitter stays within 80..120%. */
    CHECK(cam.streams[0].backoff_until_ms >= start_ms + 800u);
    CHECK(cam.streams[0].backoff_until_ms <= now_ms + 1200u);
    v380_camera_shutdown(&cam, l);
    v380_loop_free(l);
    return 0;
}

static int connect_timeout_path(void)
{
    return timer_enters_backoff(V380_CAM_CONNECTING);
}

static int auth_timeout_path(void)
{
    return timer_enters_backoff(V380_CAM_AUTH_RX);
}

static int prelogin_timeout_path(void)
{
    return timer_enters_backoff(V380_CAM_PRELOGIN_RX);
}

static int media_timeout_path(void)
{
    return timer_enters_backoff(V380_CAM_MEDIA_RX);
}

static int stream_start_timeout_path(void)
{
    return timer_enters_backoff(V380_CAM_STREAM_TX);
}

/* A streaming connection that stays silent must be recycled: the idle
 * watchdog enters BACKOFF like any other timeout. */
static int stream_idle_timeout_path(void)
{
    return timer_enters_backoff(V380_CAM_STREAMING);
}

/* An unconfigured quality must stay in IDLE: start skips it and no timer
 * is armed for it. */
static int unconfigured_stream_stays_idle(void)
{
    v380_loop *l = v380_loop_new();
    CHECK(l != NULL);
    v380_camera_config cfg;
    fill_camera_config(&cfg); /* only SD is configured */
    v380_camera cam;
    CHECK(v380_camera_init(&cam, &cfg, 3u, false, &g_camera_sink) == 0);
    CHECK(cam.streams[0].configured);
    CHECK(!cam.streams[1].configured);
    v380_camera_start(&cam, l);
    CHECK(cam.streams[0].state == V380_CAM_CONNECTING);
    CHECK(cam.streams[1].state == V380_CAM_IDLE);
    CHECK(cam.streams[1].timer < 0);
    v380_camera_shutdown(&cam, l);
    v380_loop_free(l);
    return 0;
}

/* A camera that cannot arm its retry timer must abort the loop with the
 * timer error instead of stalling in BACKOFF forever. A full timer table is
 * the reproducible form of that condition. */
static int timer_exhaustion_aborts(void)
{
    v380_loop *l = v380_loop_new();
    CHECK(l != NULL);
    int handles[V380_LOOP_MAX_TIMERS];
    for (int i = 0; i < V380_LOOP_MAX_TIMERS; i++) {
        handles[i] = v380_loop_timer(l, 60000u, V380_LK_TIMER, (uint32_t)i, 0);
        CHECK(handles[i] >= 0);
    }

    v380_camera_config cfg;
    fill_camera_config(&cfg);
    v380_camera cam;
    CHECK(v380_camera_init(&cam, &cfg, 0u, false, &g_camera_sink) == 0);
    v380_camera_start(&cam, l); /* aborts the loop on timer exhaustion */

    CHECK(v380_loop_run(l) == -ENOSPC);
    CHECK(cam.streams[0].state == V380_CAM_BACKOFF);
    v380_camera_shutdown(&cam, l);
    v380_loop_free(l);
    return 0;
}

/* M6: on_demand streams stay IDLE at start, wake when demand > 0 or touched,
 * linger when demand returns to 0, and return to IDLE once linger expires. */
static int on_demand_lifecycle(void)
{
    v380_loop *l = v380_loop_new();
    CHECK(l != NULL);
    v380_camera_config cfg;
    fill_camera_config(&cfg);
    cfg.has_stream[V380_STREAM_HD] = true;
    v380_camera cam;
    CHECK(v380_camera_init(&cam, &cfg, 0u, true, &g_camera_sink) == 0);
    v380_camera_start(&cam, l);
    /* Neither quality connects at startup in on_demand mode. */
    CHECK(cam.streams[0].state == V380_CAM_IDLE);
    CHECK(cam.streams[1].state == V380_CAM_IDLE);
    CHECK(cam.streams[0].stats.connects == 0u);
    CHECK(strcmp(v380_camera_state_name(V380_CAM_IDLE), "idle") == 0);
    CHECK(strcmp(v380_camera_state_name(V380_CAM_STREAMING), "streaming") == 0);

    /* Demand on SD wakes only SD; HD remains IDLE. */
    v380_camera_set_demand(&cam, V380_STREAM_SD, l, 1u);
    CHECK(cam.streams[0].state == V380_CAM_CONNECTING);
    CHECK(cam.streams[0].stats.connects == 1u);
    CHECK(cam.streams[1].state == V380_CAM_IDLE);

    /* Simulate reaching STREAMING, then dropping demand -> linger armed. */
    cam.streams[0].state = V380_CAM_STREAMING;
    v380_camera_set_demand(&cam, V380_STREAM_SD, l, 0u);
    CHECK(cam.streams[0].linger_deadline_ms > 0u);
    CHECK(cam.streams[0].timer >= 0);

    /* Renewed demand before linger expiry cancels linger and keeps STREAMING. */
    v380_camera_set_demand(&cam, V380_STREAM_SD, l, 1u);
    CHECK(cam.streams[0].linger_deadline_ms == 0u);
    CHECK(cam.streams[0].state == V380_CAM_STREAMING);

    /* Demand drops again and linger expires -> returns to IDLE (not BACKOFF). */
    v380_camera_set_demand(&cam, V380_STREAM_SD, l, 0u);
    CHECK(cam.streams[0].linger_deadline_ms > 0u);
    cam.streams[0].linger_deadline_ms = 1u; /* already in the past */
    v380_camera_on_timer(&cam, V380_STREAM_SD, l);
    CHECK(cam.streams[0].state == V380_CAM_IDLE);
    CHECK(cam.streams[0].timer < 0);

    /* Touch on IDLE wakes HD with a linger deadline armed. */
    v380_camera_touch(&cam, V380_STREAM_HD, l);
    CHECK(cam.streams[1].state == V380_CAM_CONNECTING);
    CHECK(cam.streams[1].linger_deadline_ms > 0u);
    CHECK(cam.streams[1].stats.connects == 1u);

    /* Expiring linger during BACKOFF also returns cleanly to IDLE. */
    cam.streams[1].state = V380_CAM_BACKOFF;
    cam.streams[1].backoff_until_ms = UINT64_MAX;
    cam.streams[1].linger_deadline_ms = 1u;
    v380_camera_on_timer(&cam, V380_STREAM_HD, l);
    CHECK(cam.streams[1].state == V380_CAM_IDLE);

    v380_camera_shutdown(&cam, l);
    v380_loop_free(l);
    return 0;
}

/* Control channel (docs/PROTOCOL.md section 4). Attaches fd as the stream's
 * control connection the way adopt_control does, without the socket move.
 * CHECKV: a helper may not return a status. */
static void attach_control(v380_camera_stream *st, v380_loop *l, int fd)
{
    st->ctrl_fd = fd;
    st->ctrl_watch_slot =
        v380_loop_watch(l, fd, V380_LK_CAMERA_CTRL, 0u, V380_LO_IN);
    st->ctrl_timer = v380_loop_timer(l, V380_CAM_CTRL_FIRST_MS,
                                     V380_LK_CTRL_TIMER, 0u,
                                     V380_CAM_CTRL_PERIOD_MS);
    CHECKV((st->ctrl_watch_slot >= 0) && (st->ctrl_timer >= 0));
}

/* A nonblocking socketpair standing in for a camera connection. */
static int open_pair(int sv[2])
{
    return socketpair(AF_UNIX, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0,
                      sv);
}

/* The heartbeat timer writes the constant 0xbc frame onto the control
 * connection and leaves nothing queued once the beat is complete. */
static int ctrl_timer_sends_heartbeat(void)
{
    v380_loop *l = v380_loop_new();
    CHECK(l != NULL);
    v380_camera_config cfg;
    fill_camera_config(&cfg);
    v380_camera cam;
    CHECK(v380_camera_init(&cam, &cfg, 0u, false, &g_camera_sink) == 0);
    v380_camera_stream *st = &cam.streams[0];
    int sv[2] = { -1, -1 };
    CHECK(open_pair(sv) == 0);
    attach_control(st, l, sv[0]);

    v380_camera_on_ctrl_timer(&cam, V380_STREAM_SD, l);
    CHECK(st->ctrl_tx_left == 0u);
    uint8_t expect[V380_PRELOGIN_CTRL_FRAME_SIZE];
    v380_prelogin_build_heartbeat(expect);
    uint8_t got[V380_PRELOGIN_CTRL_FRAME_SIZE];
    size_t len = 0;
    CHECK(v380_net_read(sv[1], got, sizeof(got), &len) == V380_NET_OK);
    CHECK(len == sizeof(got));
    CHECK(memcmp(got, expect, sizeof(got)) == 0);

    v380_camera_shutdown(&cam, l);
    CHECK(v380_net_close(sv[1]) == V380_NET_OK);
    v380_loop_free(l);
    return 0;
}

/* The camera sends no payload on the control connection: whatever arrives is
 * drained and ignored, and the stream carries on. */
static int ctrl_data_is_ignored(void)
{
    v380_loop *l = v380_loop_new();
    CHECK(l != NULL);
    v380_camera_config cfg;
    fill_camera_config(&cfg);
    v380_camera cam;
    CHECK(v380_camera_init(&cam, &cfg, 0u, false, &g_camera_sink) == 0);
    v380_camera_stream *st = &cam.streams[0];
    int sv[2] = { -1, -1 };
    CHECK(open_pair(sv) == 0);
    attach_control(st, l, sv[0]);
    st->state = V380_CAM_MEDIA_RX;

    static const uint8_t junk[5] = {1u, 2u, 3u, 4u, 5u};
    size_t len = sizeof(junk);
    CHECK(v380_net_write(sv[1], junk, &len) == V380_NET_OK);
    v380_camera_on_ctrl_event(&cam, V380_STREAM_SD, l, V380_LO_IN);
    CHECK(st->state == V380_CAM_MEDIA_RX);
    CHECK(st->ctrl_fd == sv[0]);
    CHECK(st->stats.reconnects == 0u);

    v380_camera_shutdown(&cam, l);
    CHECK(v380_net_close(sv[1]) == V380_NET_OK);
    v380_loop_free(l);
    return 0;
}

/* Losing the control connection ends the session: the stream drops the
 * control channel and enters the normal reconnect path, whether the camera
 * closed it (IN, then EOF) or the socket failed. */
static int ctrl_loss_enters_backoff(uint32_t events, v380_cam_state state)
{
    v380_loop *l = v380_loop_new();
    CHECK(l != NULL);
    v380_camera_config cfg;
    fill_camera_config(&cfg);
    v380_camera cam;
    CHECK(v380_camera_init(&cam, &cfg, 0u, false, &g_camera_sink) == 0);
    v380_camera_stream *st = &cam.streams[0];
    int sv[2] = { -1, -1 };
    CHECK(open_pair(sv) == 0);
    attach_control(st, l, sv[0]);
    st->state = state;

    bool peer_closed = (events & V380_LO_IN) != 0;
    if (peer_closed) {
        CHECK(v380_net_close(sv[1]) == V380_NET_OK);
    }
    v380_camera_on_ctrl_event(&cam, V380_STREAM_SD, l, events);
    CHECK(st->state == V380_CAM_BACKOFF);
    CHECK(st->ctrl_fd < 0);
    CHECK(st->ctrl_watch_slot < 0);
    CHECK(st->ctrl_timer < 0);
    CHECK(st->stats.reconnects == 1u);
    CHECK(st->timer >= 0); /* the retry timer is armed */

    v380_camera_shutdown(&cam, l);
    if (!peer_closed) {
        CHECK(v380_net_close(sv[1]) == V380_NET_OK);
    }
    v380_loop_free(l);
    return 0;
}

static int ctrl_eof_enters_backoff(void)
{
    return ctrl_loss_enters_backoff(V380_LO_IN, V380_CAM_MEDIA_RX);
}

static int ctrl_error_enters_backoff(void)
{
    return ctrl_loss_enters_backoff(V380_LO_ERROR, V380_CAM_STREAMING);
}

/* A move is driven by its repeat timer. When no timer is free the move must
 * not start: the wire carries the neutral frame, not the direction frame. */
static int ptz_without_timer_stays_stopped(void)
{
    v380_loop *l = v380_loop_new();
    CHECK(l != NULL);
    int handles[V380_LOOP_MAX_TIMERS];
    for (int i = 0; i < V380_LOOP_MAX_TIMERS; i++) {
        handles[i] = v380_loop_timer(l, 60000u, V380_LK_TIMER, (uint32_t)i, 0);
        CHECK(handles[i] >= 0);
    }
    v380_camera_config cfg;
    fill_camera_config(&cfg);
    v380_camera cam;
    CHECK(v380_camera_init(&cam, &cfg, 0u, false, &g_camera_sink) == 0);
    v380_camera_stream *st = &cam.streams[0];
    int sv[2] = { -1, -1 };
    CHECK(open_pair(sv) == 0);
    st->fd = sv[0];
    st->state = V380_CAM_STREAMING;
    cam.ptz_cap = true;

    CHECK(v380_camera_ptz_move(&cam, l, V380_PTZ_RIGHT, 1000u) ==
          V380_PTZ_OK);
    CHECK(cam.ptz_timer < 0);
    CHECK(cam.ptz_active_cmd == V380_PTZ_STOP);
    uint8_t expect[V380_PTZ_FRAME_SIZE];
    uint8_t got[V380_PTZ_FRAME_SIZE];
    CHECK(v380_ptz_build_frame(V380_PTZ_STOP, expect));
    size_t len = 0;
    CHECK(v380_net_read(sv[1], got, sizeof(got), &len) == V380_NET_OK);
    CHECK(len == sizeof(got));
    CHECK(memcmp(got, expect, sizeof(got)) == 0);

    v380_camera_shutdown(&cam, l);
    CHECK(v380_net_close(sv[1]) == V380_NET_OK);
    v380_loop_free(l);
    return 0;
}

/* The sound/audio-enable command queued at STREAMING reaches the media
 * connection when its delay expires (docs/PROTOCOL.md section 6). */
static int audio_cmd_written_on_timer(void)
{
    v380_loop *l = v380_loop_new();
    CHECK(l != NULL);
    v380_camera_config cfg;
    fill_camera_config(&cfg);
    v380_camera cam;
    CHECK(v380_camera_init(&cam, &cfg, 0u, false, &g_camera_sink) == 0);
    v380_camera_stream *st = &cam.streams[0];
    int sv[2] = { -1, -1 };
    CHECK(open_pair(sv) == 0);
    st->fd = sv[0];
    st->state = V380_CAM_STREAMING;
    st->audio_enabled = true;
    v380_media_build_audio_enable(true, st->audio_cmd);
    st->audio_cmd_left = V380_MEDIA_CMD_SIZE;
    st->audio_cmd_timer =
        v380_loop_timer(l, V380_CAM_AUDIO_CMD_DELAY_MS,
                        V380_LK_AUDIO_CMD_TIMER, 0u, 0);
    CHECK(st->audio_cmd_timer >= 0);

    v380_camera_on_audio_cmd_timer(&cam, V380_STREAM_SD, l);
    CHECK(st->audio_cmd_timer < 0);
    CHECK(st->audio_cmd_left == 0u);
    uint8_t expect[V380_MEDIA_CMD_SIZE];
    uint8_t got[V380_MEDIA_CMD_SIZE];
    v380_media_build_audio_enable(true, expect);
    size_t len = 0;
    CHECK(v380_net_read(sv[1], got, sizeof(got), &len) == V380_NET_OK);
    CHECK(len == sizeof(got));
    CHECK(memcmp(got, expect, sizeof(got)) == 0);

    /* The session ending first drops the command instead of sending it. */
    v380_media_build_audio_enable(true, st->audio_cmd);
    st->audio_cmd_left = V380_MEDIA_CMD_SIZE;
    st->state = V380_CAM_MEDIA_RX;
    v380_camera_on_audio_cmd_timer(&cam, V380_STREAM_SD, l);
    CHECK(st->audio_cmd_left == 0u);
    len = 0u;
    CHECK(v380_net_read(sv[1], got, sizeof(got), &len) == V380_NET_WOULD_BLOCK);

    v380_camera_shutdown(&cam, l);
    CHECK(v380_net_close(sv[1]) == V380_NET_OK);
    v380_loop_free(l);
    return 0;
}

/* Reads the bytes currently buffered on the peer socket (empty if none). */
static size_t read_peer(int fd, uint8_t *buf, size_t cap)
{
    size_t len = 0u;
    v380_net_err rc = v380_net_read(fd, buf, cap, &len);
    if ((rc != V380_NET_OK) && (rc != V380_NET_WOULD_BLOCK)) {
        fprintf(stderr, "  read_peer: unexpected net error %d\n", (int)rc);
        t_failed++;
        return 0u;
    }
    return len;
}

/* A partially written audio-enable command owns the media socket: a PTZ
 * command queued meanwhile waits for it to finish instead of splicing its
 * bytes into the middle of the 16-byte frame. */
static int audio_partial_defers_ptz(void)
{
    v380_loop *l = v380_loop_new();
    CHECK(l != NULL);
    v380_camera_config cfg;
    fill_camera_config(&cfg);
    v380_camera cam;
    CHECK(v380_camera_init(&cam, &cfg, 0u, false, &g_camera_sink) == 0);
    v380_camera_stream *st = &cam.streams[0];
    int sv[2] = { -1, -1 };
    CHECK(open_pair(sv) == 0);
    st->fd = sv[0];
    st->state = V380_CAM_STREAMING;
    st->audio_enabled = true;
    st->watch_slot = v380_loop_watch(l, st->fd, V380_LK_CAMERA, 0u, V380_LO_IN);
    CHECK(st->watch_slot >= 0);
    cam.ptz_cap = true;

    uint8_t audio[V380_MEDIA_CMD_SIZE];
    v380_media_build_audio_enable(true, audio);
    (void)memcpy(st->audio_cmd, audio, sizeof(audio));
    /* Simulate 5 of the 16 bytes already written. */
    st->audio_cmd_left = V380_MEDIA_CMD_SIZE - 5u;
    st->audio_cmd_timer = -1;

    CHECK(v380_camera_ptz_move(&cam, l, V380_PTZ_RIGHT, 1000u) ==
          V380_PTZ_OK);
    uint8_t got[64];
    CHECK(read_peer(sv[1], got, sizeof(got)) == 0u);

    /* The next writable wake finishes the audio command first. */
    v380_camera_on_event(&cam, V380_STREAM_SD, l, V380_LO_OUT);
    size_t n = read_peer(sv[1], got, sizeof(got));
    CHECK(n == 11u);
    CHECK(memcmp(got, audio + 5u, 11u) == 0);

    /* Then the queued PTZ frame goes out whole. */
    v380_camera_on_event(&cam, V380_STREAM_SD, l, V380_LO_OUT);
    uint8_t ptz[V380_PTZ_FRAME_SIZE];
    CHECK(v380_ptz_build_frame(V380_PTZ_RIGHT, ptz));
    n = read_peer(sv[1], got, sizeof(got));
    CHECK(n == sizeof(ptz));
    CHECK(memcmp(got, ptz, sizeof(ptz)) == 0);

    v380_camera_shutdown(&cam, l);
    CHECK(v380_net_close(sv[1]) == V380_NET_OK);
    v380_loop_free(l);
    return 0;
}

/* The mirror case: a partially written PTZ frame owns the media socket, so
 * the audio-enable command due meanwhile waits for it to finish. */
static int ptz_partial_defers_audio_cmd(void)
{
    v380_loop *l = v380_loop_new();
    CHECK(l != NULL);
    v380_camera_config cfg;
    fill_camera_config(&cfg);
    v380_camera cam;
    CHECK(v380_camera_init(&cam, &cfg, 0u, false, &g_camera_sink) == 0);
    v380_camera_stream *st = &cam.streams[0];
    int sv[2] = { -1, -1 };
    CHECK(open_pair(sv) == 0);
    st->fd = sv[0];
    st->state = V380_CAM_STREAMING;
    st->audio_enabled = true;
    st->watch_slot = v380_loop_watch(l, st->fd, V380_LK_CAMERA, 0u, V380_LO_IN);
    CHECK(st->watch_slot >= 0);

    uint8_t ptz[V380_PTZ_FRAME_SIZE];
    CHECK(v380_ptz_build_frame(V380_PTZ_LEFT, ptz));
    (void)memcpy(cam.ptz.tx_buf, ptz, sizeof(ptz));
    cam.ptz.tx_off = 5u; /* 5 of 16 bytes already on the wire */
    cam.ptz.tx_len = sizeof(ptz);
    cam.ptz_stream = (int)V380_STREAM_SD;

    uint8_t audio[V380_MEDIA_CMD_SIZE];
    v380_media_build_audio_enable(true, audio);
    (void)memcpy(st->audio_cmd, audio, sizeof(audio));
    st->audio_cmd_left = V380_MEDIA_CMD_SIZE;
    v380_camera_on_audio_cmd_timer(&cam, V380_STREAM_SD, l);
    uint8_t got[64];
    CHECK(read_peer(sv[1], got, sizeof(got)) == 0u);
    CHECK(st->audio_cmd_left == V380_MEDIA_CMD_SIZE);

    /* The next writable wake finishes the PTZ frame first. */
    v380_camera_on_event(&cam, V380_STREAM_SD, l, V380_LO_OUT);
    size_t n = read_peer(sv[1], got, sizeof(got));
    CHECK(n == 11u);
    CHECK(memcmp(got, ptz + 5u, 11u) == 0);

    /* Then the deferred audio-enable command goes out whole. */
    v380_camera_on_event(&cam, V380_STREAM_SD, l, V380_LO_OUT);
    n = read_peer(sv[1], got, sizeof(got));
    CHECK(n == sizeof(audio));
    CHECK(memcmp(got, audio, sizeof(audio)) == 0);
    CHECK(st->audio_cmd_left == 0u);

    v380_camera_shutdown(&cam, l);
    CHECK(v380_net_close(sv[1]) == V380_NET_OK);
    v380_loop_free(l);
    return 0;
}

/* ptz_step = on: a move lasts one V380_PTZ_STEP_MS however long the client
 * asked to hold; the default keeps the requested hold. */
static int ptz_step_caps_hold(void)
{
    static const bool step_mode[2] = { false, true };
    for (int i = 0; i < 2; i++) {
        v380_loop *l = v380_loop_new();
        CHECK(l != NULL);
        v380_camera_config cfg;
        fill_camera_config(&cfg);
        cfg.ptz_step = step_mode[i];
        v380_camera cam;
        CHECK(v380_camera_init(&cam, &cfg, 0u, false, &g_camera_sink) == 0);
        v380_camera_stream *st = &cam.streams[0];
        int sv[2] = { -1, -1 };
        CHECK(open_pair(sv) == 0);
        st->fd = sv[0];
        st->state = V380_CAM_STREAMING;
        cam.ptz_cap = true;

        struct timespec now;
        CHECK(clock_gettime(CLOCK_MONOTONIC, &now) == 0);
        uint64_t before = (uint64_t)now.tv_sec * 1000u;
        CHECK(v380_camera_ptz_move(&cam, l, V380_PTZ_RIGHT, 2000u) ==
              V380_PTZ_OK);
        uint32_t want = step_mode[i] ? V380_PTZ_STEP_MS : 2000u;
        uint64_t hold = cam.ptz_deadline_ms - before;
        CHECK((hold >= want) && (hold < want + 1000u));

        v380_camera_shutdown(&cam, l);
        CHECK(v380_net_close(sv[1]) == V380_NET_OK);
        v380_loop_free(l);
    }
    return 0;
}

/* The read-only views used by RTSP, HTTP and ONVIF report camera state,
 * audio offer, H.264 cache and counters without exposing camera internals. */
static int info_views(void)
{
    v380_loop *l = v380_loop_new();
    CHECK(l != NULL);
    v380_camera_config cfg;
    fill_camera_config(&cfg);
    cfg.has_stream[V380_STREAM_HD] = true;
    cfg.audio = true;
    v380_camera cam;
    CHECK(v380_camera_init(&cam, &cfg, 0u, false, &g_camera_sink) == 0);
    CHECK(strcmp(v380_camera_name(&cam), "front") == 0);
    v380_camera_info ci;
    v380_camera_info_get(&cam, &ci);
    CHECK(strcmp(ci.name, "front") == 0);
    CHECK(!ci.caps_known && !ci.ptz_cap && !ci.ptz_moving);
    cam.caps_known = true;
    cam.ptz_cap = true;
    cam.ptz.moving = true;
    cam.ptz.commands_total = 7u;
    cam.ptz.dropped_total = 2u;
    v380_camera_info_get(&cam, &ci);
    CHECK(ci.caps_known && ci.ptz_cap && ci.ptz_moving);
    CHECK((ci.ptz_commands_total == 7u) && (ci.ptz_dropped_total == 2u));
    cam.streams[V380_STREAM_SD].stats.stream_ups = 1u;
    cam.streams[V380_STREAM_SD].audio_enabled = true;
    cam.streams[V380_STREAM_SD].h264.valid = true;
    cam.streams[V380_STREAM_SD].fps = 15u;
    cam.streams[V380_STREAM_SD].width = 640u;
    cam.streams[V380_STREAM_SD].height = 360u;
    cam.streams[V380_STREAM_SD].stats.video_frames = 42u;
    cam.streams[V380_STREAM_SD].parser.malformed = 3u;
    v380_stream_info si;
    v380_stream_info_get(&cam, (size_t)V380_STREAM_SD, &si);
    CHECK(si.configured && !si.streaming && si.audio_enabled);
    CHECK(si.audio_offered && si.h264_valid);
    CHECK((si.fps == 15u) && (si.width == 640u) && (si.height == 360u));
    CHECK((si.stats.video_frames == 42u) && (si.malformed == 3u));
    v380_stream_info_get(&cam, 99u, &si);
    CHECK(!si.configured && (si.fps == 0u));
    CHECK(strcmp(v380_camera_name(NULL), "") == 0);
    v380_camera_shutdown(&cam, l);
    v380_loop_free(l);
    return 0;
}

int main(void)
{
    RUN(backoff_sequence);
    RUN(connect_timeout_path);
    RUN(auth_timeout_path);
    RUN(prelogin_timeout_path);
    RUN(media_timeout_path);
    RUN(stream_start_timeout_path);
    RUN(stream_idle_timeout_path);
    RUN(unconfigured_stream_stays_idle);
    RUN(timer_exhaustion_aborts);
    RUN(on_demand_lifecycle);
    RUN(ctrl_timer_sends_heartbeat);
    RUN(ctrl_data_is_ignored);
    RUN(ctrl_eof_enters_backoff);
    RUN(ctrl_error_enters_backoff);
    RUN(ptz_without_timer_stays_stopped);
    RUN(audio_cmd_written_on_timer);
    RUN(audio_partial_defers_ptz);
    RUN(ptz_partial_defers_audio_cmd);
    RUN(ptz_step_caps_hold);
    RUN(info_views);
    return test_report();
}
