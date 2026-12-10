/* SPDX-License-Identifier: GPL-2.0-only */

/* Per-camera authentication session (PLAN.md sections 6.1, 8; M1 scope:
 * connect -> cmd 1167 -> cmd 1168 -> classify). The state machine is driven
 * by the service dispatcher; it owns one socket watcher and at most one
 * outstanding loop timer, both keyed by the camera index. */

#ifndef V380_CAMERA_H
#define V380_CAMERA_H

#include "v380/auth.h"
#include "v380/config.h"
#include "v380/loop.h"
#include "v380/net.h"

#include <stddef.h>
#include <stdint.h>

/* Timeouts and backoff policy (docs/PROTOCOL.md section 11, PLAN.md
 * sections 6.1 and 8): exponential network backoff 1 s..30 s with +/-20%
 * jitter; authentication rejections back off for a minute-scale interval
 * with the same jitter. All constants are unsigned so shifting stays
 * unsigned. */
#define V380_CAM_CONNECT_TIMEOUT_MS 5000u
#define V380_CAM_AUTH_TIMEOUT_MS 5000u
#define V380_CAM_BACKOFF_BASE_MS 1000u
#define V380_CAM_BACKOFF_MAX_MS 30000u
#define V380_CAM_AUTH_REJECT_BACKOFF_MS 60000u

typedef enum {
    V380_CAM_IDLE = 0,
    V380_CAM_CONNECTING,
    V380_CAM_AUTH_TX,
    V380_CAM_AUTH_RX,
    V380_CAM_AUTH_OK, /* M1 terminal state; M2 continues the handshake */
    V380_CAM_BACKOFF
} v380_cam_state;

typedef struct {
    const v380_camera_config *cfg;
    uint32_t index; /* position in the service camera table */
    v380_cam_state state;
    int fd;
    int watch_slot;
    int timer;
    uint32_t failures; /* consecutive network-class failures */
    /* Secrets: random key + encrypted password material. Zeroized on
     * shutdown and never logged. */
    uint8_t envelope[V380_AUTH_ENVELOPE_LEN];
    uint8_t tx[V380_AUTH_REQ_SIZE];
    size_t tx_left;
    uint8_t rx[V380_AUTH_RESP_SIZE];
    size_t rx_len;
} v380_camera;

/* Base reconnect delay for the given consecutive failure count (1 -> 1 s,
 * 2 -> 2 s, 3 -> 4 s, ... capped at 30 s) before jitter. Exposed for tests;
 * the state machine applies +/-20% jitter on top. A failure count of 0 is a
 * programming error and recovers to the cap. */
[[nodiscard]] uint32_t v380_camera_backoff_base_ms(uint32_t failures);

/* Binds the camera to its config and service index; no I/O. */
void v380_camera_init(v380_camera *cam, const v380_camera_config *cfg,
                      uint32_t index);

/* Begins the auth handshake (CONNECTING). Failures enter the bounded
 * backoff path internally. If the retry timer cannot be armed (loop timer
 * table exhausted) the loop is aborted with the timer error instead of
 * leaving the camera stalled forever. */
void v380_camera_start(v380_camera *cam, v380_loop *loop);

/* Handles socket readiness flags (V380_LO_*). */
void v380_camera_on_event(v380_camera *cam, v380_loop *loop, uint32_t events);

/* Handles the expiry of the outstanding timer. */
void v380_camera_on_timer(v380_camera *cam, v380_loop *loop);

/* Closes sockets, cancels timers, and zeroizes secret material. */
void v380_camera_shutdown(v380_camera *cam, v380_loop *loop);

#endif /* V380_CAMERA_H */
