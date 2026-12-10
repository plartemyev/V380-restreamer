/* SPDX-License-Identifier: GPL-2.0-only */

/* Service singleton and event routing (PLAN.md sections 5.2, 5.3). The
 * single static instance is the rule 6 exception (section 16.1); dispatch
 * is a bounded switch over the closed loop-kind enum (rule 9: no function
 * pointers anywhere in the dispatch path). */

#include "v380/service.h"

#include "v380/assert.h"
#include "v380/camera.h"
#include "v380/log.h"

#include <errno.h>
#include <string.h>

typedef struct {
    v380_loop *loop;
    const v380_config *cfg;
    bool started;
    v380_camera cameras[V380_CONFIG_MAX_CAMERAS];
} v380_service;

/* The single service instance owned by main (rule 6 exception, PLAN.md
 * section 16.1). */
static v380_service v380_svc;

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
    v380_svc.started = true;
    for (size_t i = 0; i < cfg->camera_count; i++) {
        v380_camera *cam = &v380_svc.cameras[i];
        int rc = v380_camera_init(cam, &cfg->cameras[i], (uint32_t)i);
        if (rc != 0) {
            for (size_t k = 0; k < i; k++) {
                v380_camera_shutdown(&v380_svc.cameras[k], loop);
            }
            (void)memset(&v380_svc, 0, sizeof(v380_svc));
            v380_log(V380_LOG_ERROR, "service", "camera_init_failed",
                     "index=%zu rc=%d", i, rc);
            return rc;
        }
        v380_camera_start(cam, loop);
    }
    v380_log(V380_LOG_INFO, "service", "started", "cameras=%zu",
             cfg->camera_count);
    return 0;
}

void v380_service_shutdown(void)
{
    if (!V380_ASSERT(v380_svc.started)) {
        return;
    }
    if (!V380_ASSERT(v380_svc.cfg != NULL) ||
        !V380_ASSERT(v380_svc.cfg->camera_count <= V380_CONFIG_MAX_CAMERAS)) {
        v380_svc.started = false;
        return;
    }
    for (size_t i = 0; i < v380_svc.cfg->camera_count; i++) {
        v380_camera_shutdown(&v380_svc.cameras[i], v380_svc.loop);
    }
    (void)memset(&v380_svc, 0, sizeof(v380_svc));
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
    /* The loop id is the stream slot: camera index * 2 + quality (see
     * include/v380/loop.h). */
    uint32_t camera_index = id / (uint32_t)V380_STREAM_COUNT;
    size_t qi = (size_t)(id % (uint32_t)V380_STREAM_COUNT);
    if (!V380_ASSERT(camera_index < (uint32_t)v380_svc.cfg->camera_count)) {
        return;
    }
    v380_camera *cam = &v380_svc.cameras[camera_index];
    switch (kind) {
    case V380_LK_CAMERA:
        v380_camera_on_event(cam, qi, v380_svc.loop, events);
        break;
    case V380_LK_TIMER:
        v380_camera_on_timer(cam, qi, v380_svc.loop);
        break;
    default:
        /* The enum is closed; this is unreachable (rule 5 documents it). */
        if (!V380_ASSERT(false)) {
            return;
        }
        break;
    }
}
