/* SPDX-License-Identifier: GPL-2.0-only */

/* Service instance and event routing: owns the camera table, the RTSP
 * server and the HTTP server, and routes every loop event through one
 * bounded switch. */

#ifndef V380_SERVICE_H
#define V380_SERVICE_H

#include "v380/config.h"
#include "v380/frame.h"
#include "v380/loop.h"
#include "v380/ptz.h"

#include <stddef.h>
#include <stdint.h>

/* Periodic per-stream and server stats summary interval. */
#define V380_SERVICE_STATS_INTERVAL_MS 30000u

/* Starts every configured camera session (or leaves them IDLE in on_demand
 * mode until RTSP clients attach) and the RTSP listener. Returns 0 on success,
 * -ENOMEM when a per-stream frame buffer, an AES context, or the RTSP queue
 * pool cannot be allocated, a negative errno when the RTSP listener cannot be
 * bound or the stats timer cannot be armed, or -EINVAL when the service was
 * already initialized or called with invalid parameters. Camera connect/auth
 * failures are handled by the per-camera state machines (bounded backoff) and
 * never fail initialization. */
[[nodiscard]] int v380_service_init(v380_loop *loop, const v380_config *cfg);

/* Closes all RTSP clients and camera sessions; safe to call once before
 * loop teardown. When stopping is true, sends systemd STOPPING=1 first; the
 * in-process SIGHUP reload passes false and immediately re-initializes. */
void v380_service_shutdown(bool stopping);

#endif /* V380_SERVICE_H */
