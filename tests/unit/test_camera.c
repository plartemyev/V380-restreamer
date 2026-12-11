/* SPDX-License-Identifier: GPL-2.0-only */

/* Camera backoff unit tests (PLAN.md sections 6.1, 11, 17): the base delay
 * sequence is 1 s, 2 s, 4 s, 8 s, 16 s, then the 30 s cap. The state machine
 * adds +/-20% jitter on top; this test pins the documented base. */

#include "test_util.h"
#include "v380/camera.h"

#include <arpa/inet.h>
#include <errno.h>
#include <netinet/in.h>
#include <string.h>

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
    CHECK(v380_camera_init(&cam, &cfg, 0u, false) == 0);
    cam.streams[0].state = state;
    cam.streams[0].timer = -1; /* the fired handle is spent */
    v380_camera_on_timer(&cam, 0u, l);
    CHECK(cam.streams[0].state == V380_CAM_BACKOFF);
    CHECK(cam.streams[0].timer >= 0);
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

/* An unconfigured quality must stay in IDLE: start() skips it and no timer
 * is armed for it. */
static int unconfigured_stream_stays_idle(void)
{
    v380_loop *l = v380_loop_new();
    CHECK(l != NULL);
    v380_camera_config cfg;
    fill_camera_config(&cfg); /* only SD is configured */
    v380_camera cam;
    CHECK(v380_camera_init(&cam, &cfg, 3u, false) == 0);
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
    CHECK(v380_camera_init(&cam, &cfg, 0u, false) == 0);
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
    CHECK(v380_camera_init(&cam, &cfg, 0u, true) == 0);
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
    return test_report();
}
