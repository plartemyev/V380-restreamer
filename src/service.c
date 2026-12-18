/* SPDX-License-Identifier: GPL-2.0-only */

/* Service singleton and event routing (PLAN.md sections 5.2, 5.3). The
 * single static instance is the rule 6 exception (section 16.1); dispatch
 * is a bounded switch over the closed loop-kind enum (rule 9: no function
 * pointers anywhere in the dispatch path). */

#include "v380/service.h"

#include "v380/assert.h"
#include "v380/camera.h"
#include "v380/http.h"
#include "v380/log.h"
#include "v380/notify.h"
#include "v380/rtsp.h"

#include <errno.h>
#include <string.h>

/* Worst-case demands on the fixed event-loop tables (rule 2). Every constant
 * below is part of the capacity contract; a change that would outgrow the
 * tables fails to compile instead of exhausting them at runtime. */
static_assert(((size_t)V380_CONFIG_MAX_CAMERAS *
               ((size_t)V380_STREAM_COUNT * 3u + 1u)) +
                  (size_t)V380_RTSP_MAX_CLIENTS +
                  (size_t)V380_HTTP_MAX_CLIENTS + 2u <=
              (size_t)V380_LOOP_MAX_TIMERS);
static_assert(((size_t)V380_CONFIG_MAX_CAMERAS * (size_t)V380_STREAM_COUNT *
               2u) +
                  (size_t)V380_RTSP_MAX_CLIENTS * 3u +
                  (size_t)V380_HTTP_MAX_CLIENTS + 2u <=
              (size_t)V380_LOOP_MAX_WATCHERS);

typedef struct {
    v380_loop *loop;
    const v380_config *cfg;
    bool started;
    int stats_timer;
    int watchdog_timer;
    v380_notify notify;
    v380_camera cameras[V380_CONFIG_MAX_CAMERAS];
    v380_rtsp_server rtsp;
    v380_http_server http;
} v380_service;

/* The single service instance owned by main (rule 6 exception, PLAN.md
 * section 16.1). */
static v380_service v380_svc;

/* Logs one server summary line and one per-stream line for every configured
 * quality (PLAN.md section 15, M6). Uses camera names, never device IDs. */
static void log_stats(void)
{
    if (!V380_ASSERT(v380_svc.cfg != NULL) ||
        !V380_ASSERT(v380_svc.cfg->camera_count <= V380_CONFIG_MAX_CAMERAS)) {
        return;
    }
    const v380_rtsp_server *rs = &v380_svc.rtsp;
    v380_log(V380_LOG_INFO, "stats", "server_stats",
             "clients=%u pool_free=%zu pool_total=%u connections=%llu "
             "requests=%llu bad_requests=%llu slow_clients=%llu "
             "rate_limited=%llu log_dropped=%llu",
             v380_rtsp_client_count(rs), rs->free_count,
             (unsigned)V380_RTSP_POOL_CHUNKS,
             (unsigned long long)rs->stats.connections,
             (unsigned long long)rs->stats.requests,
             (unsigned long long)rs->stats.bad_requests,
             (unsigned long long)rs->stats.slow_clients,
             (unsigned long long)rs->stats.rate_limited,
             (unsigned long long)v380_log_dropped_count());
    for (size_t i = 0; i < v380_svc.cfg->camera_count; i++) {
        const v380_camera *cam = &v380_svc.cameras[i];
        for (size_t qi = 0; qi < V380_STREAM_COUNT; qi++) {
            const v380_camera_stream *st = &cam->streams[qi];
            if (!st->configured) {
                continue;
            }
            const v380_rtsp_stream_stats *rss = &rs->stream_stats[i][qi];
            uint32_t subs = v380_rtsp_stream_clients(rs, (uint32_t)i,
                                                     (v380_stream_kind)qi);
            v380_log(V380_LOG_INFO, "stats", "stream_stats",
                     "camera=%s stream=%s state=%s subscribers=%u "
                     "connects=%llu stream_ups=%llu reconnects=%llu "
                     "video=%llu video_dropped=%llu audio=%llu "
                     "audio_dropped=%llu malformed=%llu "
                     "rtsp_video_packets=%llu rtsp_video_dropped=%llu "
                     "rtsp_audio_packets=%llu rtsp_audio_dropped=%llu",
                     cam->cfg->name, v380_stream_name((v380_stream_kind)qi),
                     v380_camera_state_name(st->state), subs,
                     (unsigned long long)st->stats.connects,
                     (unsigned long long)st->stats.stream_ups,
                     (unsigned long long)st->stats.reconnects,
                     (unsigned long long)st->stats.video_frames,
                     (unsigned long long)st->stats.video_dropped,
                     (unsigned long long)st->stats.audio_frames,
                     (unsigned long long)st->stats.audio_dropped,
                     (unsigned long long)st->parser.malformed,
                     (unsigned long long)rss->video_packets,
                     (unsigned long long)rss->video_dropped,
                     (unsigned long long)rss->audio_packets,
                     (unsigned long long)rss->audio_dropped);
        }
    }
}

static void shutdown_cameras(size_t count, v380_loop *loop)
{
    if (!V380_ASSERT(loop != NULL) ||
        !V380_ASSERT(count <= V380_CONFIG_MAX_CAMERAS)) {
        return;
    }
    for (size_t i = 0; i < count; i++) {
        v380_camera_shutdown(&v380_svc.cameras[i], loop);
    }
}

static int init_servers(v380_loop *loop, const v380_config *cfg)
{
    if (!V380_ASSERT((loop != NULL) && (cfg != NULL))) {
        return -EINVAL;
    }
    int rc = v380_rtsp_init(&v380_svc.rtsp, loop, &cfg->server,
                            v380_svc.cameras, cfg->camera_count);
    if (rc != 0) {
        v380_log(V380_LOG_ERROR, "service", "rtsp_init_failed", "rc=%d", rc);
        return rc;
    }
    rc = v380_http_init(&v380_svc.http, loop, &cfg->server, v380_svc.cameras,
                        cfg->camera_count, &v380_svc.rtsp);
    if (rc != 0) {
        v380_svc.started = false;
        v380_rtsp_shutdown(&v380_svc.rtsp, loop);
        v380_log(V380_LOG_ERROR, "service", "http_init_failed", "rc=%d", rc);
        return rc;
    }
    v380_svc.stats_timer = v380_loop_timer(
        loop, V380_SERVICE_STATS_INTERVAL_MS, V380_LK_STATS_TIMER, 0u,
        V380_SERVICE_STATS_INTERVAL_MS);
    if (v380_svc.stats_timer < 0) {
        rc = v380_svc.stats_timer;
        v380_svc.started = false;
        v380_http_shutdown(&v380_svc.http, loop);
        v380_rtsp_shutdown(&v380_svc.rtsp, loop);
        v380_log(V380_LOG_ERROR, "service", "stats_timer_failed", "rc=%d", rc);
        return rc;
    }
    return 0;
}

/* Initializes the notify socket and arms the systemd watchdog ping timer
 * when WATCHDOG_USEC asks for one. On a timer-table failure tears the whole
 * service down again and returns the negative errno. */
static int start_notify(v380_loop *loop, const v380_config *cfg)
{
    if (!V380_ASSERT(loop != NULL) || !V380_ASSERT(cfg != NULL)) {
        return -EINVAL;
    }
    int nrc = v380_notify_init(&v380_svc.notify);
    if (nrc != 0) {
        v380_log(V380_LOG_WARN, "service", "notify_init_failed", "rc=%d", nrc);
    }
    uint32_t wd_ms = v380_notify_watchdog_ms(&v380_svc.notify);
    if (wd_ms == 0u) {
        return 0;
    }
    v380_svc.watchdog_timer =
        v380_loop_timer(loop, wd_ms, V380_LK_WATCHDOG_TIMER, 0u, wd_ms);
    if (v380_svc.watchdog_timer >= 0) {
        return 0;
    }
    int rc = v380_svc.watchdog_timer;
    v380_svc.watchdog_timer = -1;
    if (v380_svc.stats_timer >= 0) {
        v380_loop_timer_cancel(loop, v380_svc.stats_timer);
        v380_svc.stats_timer = -1;
    }
    v380_svc.started = false;
    v380_notify_close(&v380_svc.notify);
    v380_http_shutdown(&v380_svc.http, loop);
    v380_rtsp_shutdown(&v380_svc.rtsp, loop);
    shutdown_cameras(cfg->camera_count, loop);
    (void)memset(&v380_svc, 0, sizeof(v380_svc));
    v380_log(V380_LOG_ERROR, "service", "watchdog_timer_failed", "rc=%d", rc);
    return rc;
}

int v380_service_init(v380_loop *loop, const v380_config *cfg)
{
    if (!V380_ASSERT(loop != NULL) || !V380_ASSERT(cfg != NULL) ||
        !V380_ASSERT(cfg->camera_count <= V380_CONFIG_MAX_CAMERAS)) {
        return -EINVAL;
    }
    if (!V380_ASSERT(!v380_svc.started)) {
        return -EINVAL;
    }
    (void)memset(&v380_svc, 0, sizeof(v380_svc));
    v380_svc.loop = loop;
    v380_svc.cfg = cfg;
    v380_svc.stats_timer = -1;
    v380_svc.watchdog_timer = -1;
    v380_svc.started = true;
    bool on_demand = !cfg->server.always_on;
    for (size_t i = 0; i < cfg->camera_count; i++) {
        v380_camera *cam = &v380_svc.cameras[i];
        int rc = v380_camera_init(cam, &cfg->cameras[i], (uint32_t)i,
                                  on_demand);
        if (rc != 0) {
            shutdown_cameras(i, loop);
            (void)memset(&v380_svc, 0, sizeof(v380_svc));
            v380_log(V380_LOG_ERROR, "service", "camera_init_failed",
                     "index=%zu rc=%d", i, rc);
            return rc;
        }
        v380_camera_start(cam, loop);
    }
    int rc = init_servers(loop, cfg);
    if (rc != 0) {
        shutdown_cameras(cfg->camera_count, loop);
        (void)memset(&v380_svc, 0, sizeof(v380_svc));
        return rc;
    }
    rc = start_notify(loop, cfg);
    if (rc != 0) {
        return rc;
    }
    v380_log(V380_LOG_INFO, "service", "started", "cameras=%zu mode=%s",
             cfg->camera_count, on_demand ? "on_demand" : "always");
    v380_notify_ready(&v380_svc.notify);
    return 0;
}

void v380_service_shutdown(bool stopping)
{
    if (!V380_ASSERT(v380_svc.started)) {
        return;
    }
    if (!V380_ASSERT(v380_svc.cfg != NULL) ||
        !V380_ASSERT(v380_svc.cfg->camera_count <= V380_CONFIG_MAX_CAMERAS)) {
        v380_svc.started = false;
        return;
    }
    if (stopping) {
        v380_notify_stopping(&v380_svc.notify);
    }
    if (v380_svc.stats_timer >= 0) {
        v380_loop_timer_cancel(v380_svc.loop, v380_svc.stats_timer);
        v380_svc.stats_timer = -1;
    }
    if (v380_svc.watchdog_timer >= 0) {
        v380_loop_timer_cancel(v380_svc.loop, v380_svc.watchdog_timer);
        v380_svc.watchdog_timer = -1;
    }
    log_stats();
    /* Prevent client_close() from pushing demand updates to cameras that are
     * about to shut down. */
    v380_svc.started = false;
    /* Servers first: nothing is published or commanded once cameras stop. */
    v380_http_shutdown(&v380_svc.http, v380_svc.loop);
    v380_rtsp_shutdown(&v380_svc.rtsp, v380_svc.loop);
    shutdown_cameras(v380_svc.cfg->camera_count, v380_svc.loop);
    v380_notify_close(&v380_svc.notify);
    (void)memset(&v380_svc, 0, sizeof(v380_svc));
}

/* Routes one camera event. The loop id is the stream slot: camera index *
 * V380_STREAM_COUNT + quality (see include/v380/loop.h). */
static void dispatch_camera(v380_loop_kind kind, uint32_t id,
                            uint32_t events)
{
    uint32_t camera_index = id / (uint32_t)V380_STREAM_COUNT;
    size_t qi = (size_t)(id % (uint32_t)V380_STREAM_COUNT);
    if (!V380_ASSERT(camera_index < (uint32_t)v380_svc.cfg->camera_count)) {
        return;
    }
    v380_camera *cam = &v380_svc.cameras[camera_index];
    if (kind == V380_LK_CAMERA) {
        v380_camera_on_event(cam, qi, v380_svc.loop, events);
    } else if (kind == V380_LK_TIMER) {
        v380_camera_on_timer(cam, qi, v380_svc.loop);
    } else if (kind == V380_LK_CAMERA_CTRL) {
        v380_camera_on_ctrl_event(cam, qi, v380_svc.loop, events);
    } else if (kind == V380_LK_CTRL_TIMER) {
        v380_camera_on_ctrl_timer(cam, qi, v380_svc.loop);
    } else {
        v380_camera_on_audio_cmd_timer(cam, qi, v380_svc.loop);
    }
}

void v380_service_dispatch(v380_loop_kind kind, uint32_t id, uint32_t events)
{
    if (!V380_ASSERT(v380_svc.started)) {
        return;
    }
    if (!V380_ASSERT(v380_svc.cfg != NULL) ||
        !V380_ASSERT(v380_svc.loop != NULL)) {
        return;
    }
    switch (kind) {
    case V380_LK_RTSP_LISTENER:
        v380_rtsp_accept(&v380_svc.rtsp, v380_svc.loop);
        break;
    case V380_LK_RTSP_CLIENT:
        v380_rtsp_on_event(&v380_svc.rtsp, id, v380_svc.loop, events);
        break;
    case V380_LK_RTSP_RTCP:
        v380_rtsp_on_rtcp(&v380_svc.rtsp, id);
        break;
    case V380_LK_RTSP_TIMER:
        v380_rtsp_on_timer(&v380_svc.rtsp, id, v380_svc.loop);
        break;
    case V380_LK_HTTP_LISTENER:
        v380_http_accept(&v380_svc.http, v380_svc.loop);
        break;
    case V380_LK_HTTP_CLIENT:
        v380_http_on_event(&v380_svc.http, id, v380_svc.loop, events);
        break;
    case V380_LK_HTTP_TIMER:
        v380_http_on_timer(&v380_svc.http, id, v380_svc.loop);
        break;
    case V380_LK_WATCHDOG_TIMER:
        v380_notify_watchdog(&v380_svc.notify);
        break;
    case V380_LK_PTZ_TIMER:
        if (V380_ASSERT(id < (uint32_t)v380_svc.cfg->camera_count)) {
            v380_camera_on_ptz_timer(&v380_svc.cameras[id], v380_svc.loop);
        }
        break;
    case V380_LK_CAMERA:
    case V380_LK_TIMER:
    case V380_LK_CAMERA_CTRL:
    case V380_LK_CTRL_TIMER:
    case V380_LK_AUDIO_CMD_TIMER:
        dispatch_camera(kind, id, events);
        break;
    case V380_LK_STATS_TIMER:
        log_stats();
        break;
    default:
        /* The enum is closed; this is unreachable (rule 5 documents it). */
        if (!V380_ASSERT(false)) {
            return;
        }
        break;
    }
}

void v380_service_publish_frame(uint32_t camera_index, v380_stream_kind quality,
                                const uint8_t *au, size_t len,
                                const v380_h264_info *info, bool key_hint,
                                uint64_t capture_ms)
{
    /* Unit tests drive camera streams without a started service: there
     * are no subscribers to fan out to. */
    if (!v380_svc.started) {
        return;
    }
    if (!V380_ASSERT(v380_svc.loop != NULL) ||
        !V380_ASSERT(camera_index < (uint32_t)v380_svc.cfg->camera_count)) {
        return;
    }
    v380_rtsp_publish(&v380_svc.rtsp, v380_svc.loop, camera_index, quality, au,
                      len, info, key_hint, capture_ms);
}

void v380_service_stream_down(uint32_t camera_index,
                              v380_stream_kind quality)
{
    /* Unit tests drive camera streams without a started service: no RTSP
     * subscribers exist to re-arm. */
    if (!v380_svc.started) {
        return;
    }
    if (!V380_ASSERT(v380_svc.loop != NULL) ||
        !V380_ASSERT(v380_svc.cfg != NULL) ||
        !V380_ASSERT(camera_index < (uint32_t)v380_svc.cfg->camera_count) ||
        !V380_ASSERT((quality == V380_STREAM_SD) ||
                     (quality == V380_STREAM_HD))) {
        return;
    }
    v380_rtsp_stream_down(&v380_svc.rtsp, v380_svc.loop, camera_index,
                          quality);
}

void v380_service_publish_audio(uint32_t camera_index, v380_stream_kind quality,
                                const uint8_t *pcm, size_t packets,
                                uint64_t capture_ms)
{
    /* Unit tests drive camera streams without a started service: there
     * are no subscribers to fan out to. */
    if (!v380_svc.started) {
        return;
    }
    if (!V380_ASSERT(v380_svc.loop != NULL) || !V380_ASSERT(pcm != NULL) ||
        !V380_ASSERT(camera_index < (uint32_t)v380_svc.cfg->camera_count)) {
        return;
    }
    v380_rtsp_publish_audio(&v380_svc.rtsp, v380_svc.loop, camera_index,
                            quality, pcm, packets, capture_ms);
}

void v380_service_stream_demand(uint32_t camera_index,
                                v380_stream_kind quality, uint32_t demand)
{
    /* Unit tests drive the RTSP server without a started service. */
    if (!v380_svc.started) {
        return;
    }
    if (!V380_ASSERT(v380_svc.loop != NULL) ||
        !V380_ASSERT(v380_svc.cfg != NULL) ||
        !V380_ASSERT(camera_index < (uint32_t)v380_svc.cfg->camera_count) ||
        !V380_ASSERT((quality == V380_STREAM_SD) ||
                     (quality == V380_STREAM_HD))) {
        return;
    }
    v380_camera_set_demand(&v380_svc.cameras[camera_index], (size_t)quality,
                           v380_svc.loop, demand);
}

void v380_service_stream_touch(uint32_t camera_index,
                               v380_stream_kind quality)
{
    /* Unit tests drive the RTSP server without a started service. */
    if (!v380_svc.started) {
        return;
    }
    if (!V380_ASSERT(v380_svc.loop != NULL) ||
        !V380_ASSERT(v380_svc.cfg != NULL) ||
        !V380_ASSERT(camera_index < (uint32_t)v380_svc.cfg->camera_count) ||
        !V380_ASSERT((quality == V380_STREAM_SD) ||
                     (quality == V380_STREAM_HD))) {
        return;
    }
    v380_camera_touch(&v380_svc.cameras[camera_index], (size_t)quality,
                      v380_svc.loop);
}

v380_ptz_err v380_service_ptz_move(uint32_t camera_index, v380_ptz_cmd cmd,
                                   uint32_t stop_ms)
{
    if (!v380_svc.started) {
        return V380_PTZ_E_NO_STREAM;
    }
    if (!V380_ASSERT(v380_svc.loop != NULL) ||
        !V380_ASSERT(v380_svc.cfg != NULL) ||
        !V380_ASSERT(camera_index < (uint32_t)v380_svc.cfg->camera_count)) {
        return V380_PTZ_E_PARAM;
    }
    return v380_camera_ptz_move(&v380_svc.cameras[camera_index], v380_svc.loop,
                                cmd, stop_ms);
}

v380_ptz_err v380_service_ptz_stop(uint32_t camera_index)
{
    if (!v380_svc.started) {
        return V380_PTZ_E_NO_STREAM;
    }
    if (!V380_ASSERT(v380_svc.loop != NULL) ||
        !V380_ASSERT(v380_svc.cfg != NULL) ||
        !V380_ASSERT(camera_index < (uint32_t)v380_svc.cfg->camera_count)) {
        return V380_PTZ_E_PARAM;
    }
    return v380_camera_ptz_stop(&v380_svc.cameras[camera_index], v380_svc.loop);
}
