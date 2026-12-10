/* SPDX-License-Identifier: GPL-2.0-only */

/* Per-camera login session (PLAN.md sections 5.1, 6.1, 8; M2 scope). Each
 * configured quality (SD/HD) is an independent camera_stream state machine:
 *
 *   IDLE -> CONNECTING -> AUTH_TX -> AUTH_RX -> PRELOGIN_CONNECTING
 *        -> PRELOGIN_TX -> PRELOGIN_RX -> MEDIA_CONNECTING -> MEDIA_TX
 *        -> MEDIA_RX -> STREAM_TX -> STREAMING
 *
 * with every failure entering BACKOFF (exponential for network-class
 * failures, minute-scale for auth rejections). AUTH+PRELOGIN+MEDIA each run
 * on their own TCP connection (docs/PROTOCOL.md sections 1, 4, 5). The
 * state machine is driven by the service dispatcher; each stream owns one
 * socket watcher and at most one outstanding loop timer, keyed by the
 * stream slot id = camera index * 2 + quality. STREAMING is a byte sink in
 * M2; frame parsing lands in M3. */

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
 * with the same jitter; every login stage gets the 5 s response timeout;
 * a streaming connection that stays silent for 10 s is recycled. All
 * constants are unsigned so shifting stays unsigned. */
#define V380_CAM_CONNECT_TIMEOUT_MS 5000u
#define V380_CAM_AUTH_TIMEOUT_MS 5000u
#define V380_CAM_PRELOGIN_TIMEOUT_MS 5000u
#define V380_CAM_MEDIA_TIMEOUT_MS 5000u
#define V380_CAM_STREAM_IDLE_MS 10000u
#define V380_CAM_BACKOFF_BASE_MS 1000u
#define V380_CAM_BACKOFF_MAX_MS 30000u
#define V380_CAM_AUTH_REJECT_BACKOFF_MS 60000u

typedef enum {
    V380_CAM_IDLE = 0,
    V380_CAM_CONNECTING,          /* auth TCP connect in progress */
    V380_CAM_AUTH_TX,             /* writing cmd 1167 */
    V380_CAM_AUTH_RX,             /* reading cmd 1168 */
    V380_CAM_PRELOGIN_CONNECTING, /* prelogin TCP connect (new connection) */
    V380_CAM_PRELOGIN_TX,         /* writing cmd 377 */
    V380_CAM_PRELOGIN_RX,         /* reading cmd 477 */
    V380_CAM_MEDIA_CONNECTING,    /* media TCP connect (new connection) */
    V380_CAM_MEDIA_TX,            /* writing cmd 301 */
    V380_CAM_MEDIA_RX,            /* reading [ack] || cmd 401 */
    V380_CAM_STREAM_TX,           /* writing cmd 303 */
    V380_CAM_STREAMING,           /* camera sends media; M3 parses frames */
    V380_CAM_BACKOFF              /* waiting for the retry timer */
} v380_cam_state;

typedef struct {
    v380_cam_state state;
    bool configured; /* the config lists this quality */
    uint8_t quality; /* v380_stream_kind value: 0 = SD, 1 = HD */
    int fd;
    int watch_slot;
    int timer;
    uint32_t failures; /* consecutive network-class failures */
    /* Auth results; opaque, never logged (docs/PROTOCOL.md section 3.2). */
    uint32_t ticket;
    uint32_t session;
    bool audio_cap; /* cmd 1168 audio capability byte; drives the 301 code */
    /* Secrets: random key + encrypted password material. Zeroized after
     * use and never logged. */
    uint8_t envelope[V380_AUTH_ENVELOPE_LEN];
    /* Outgoing request; cmd 1167 (520 bytes) is the largest layout. */
    uint8_t tx[V380_AUTH_REQ_SIZE];
    size_t tx_left;
    /* Incoming response; cmd 1168 (256 bytes) is the largest layout. */
    uint8_t rx[V380_AUTH_RESP_SIZE];
    size_t rx_len;
    /* Negotiated media parameters from cmd 401. */
    uint16_t fps;
    uint32_t width;
    uint32_t height;
    uint32_t max_packet;
    uint8_t audio_freq_code;
    uint8_t audio_bits;
    uint8_t audio_channels;
} v380_camera_stream;

typedef struct {
    const v380_camera_config *cfg;
    uint32_t index; /* position in the service camera table */
    v380_camera_stream streams[V380_STREAM_COUNT];
} v380_camera;

/* Base reconnect delay for the given consecutive failure count (1 -> 1 s,
 * 2 -> 2 s, 3 -> 4 s, ... capped at 30 s) before jitter. Exposed for tests;
 * the state machine applies +/-20% jitter on top. A failure count of 0 is a
 * programming error and recovers to the cap. */
[[nodiscard]] uint32_t v380_camera_backoff_base_ms(uint32_t failures);

/* Binds the camera to its config and service index; no I/O. Streams whose
 * quality is not listed in the config stay in IDLE. */
void v380_camera_init(v380_camera *cam, const v380_camera_config *cfg,
                      uint32_t index);

/* Starts every configured stream (CONNECTING). Failures enter the bounded
 * backoff path internally. If a retry timer cannot be armed (loop timer
 * table exhausted) the loop is aborted with the timer error instead of
 * leaving the stream stalled forever. */
void v380_camera_start(v380_camera *cam, v380_loop *loop);

/* Handles socket readiness flags (V380_LO_*) for stream quality qi. */
void v380_camera_on_event(v380_camera *cam, size_t qi, v380_loop *loop,
                          uint32_t events);

/* Handles the expiry of the outstanding timer of stream quality qi. */
void v380_camera_on_timer(v380_camera *cam, size_t qi, v380_loop *loop);

/* Closes sockets, cancels timers, and zeroizes secret material. */
void v380_camera_shutdown(v380_camera *cam, v380_loop *loop);

#endif /* V380_CAMERA_H */
