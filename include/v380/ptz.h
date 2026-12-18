/* SPDX-License-Identifier: GPL-2.0-only */

/* PTZ command framing, velocity mapping, bounded queue, and rate limiter
 * (docs/PROTOCOL.md section 9, PLAN.md section 12.3). Zero allocation;
 * fixed 8-entry queue and 5 commands/s sliding window per camera. */

#ifndef V380_PTZ_H
#define V380_PTZ_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#define V380_PTZ_FRAME_SIZE 16u
#define V380_PTZ_QUEUE_DEPTH 8u
#define V380_PTZ_RATE_LIMIT 5u
#define V380_PTZ_RATE_WINDOW_MS 1000u
#define V380_PTZ_STOP_DEFAULT_MS 500u
#define V380_PTZ_STOP_MIN_MS 100u
#define V380_PTZ_STOP_MAX_MS 5000u
#define V380_PTZ_REPEAT_MS 100u /* 10 Hz repeat while ContinuousMove is active */
/* ptz_step = on: one press is one move of this length. On the tested v31
 * camera 0.3 s (three direction frames) is the shortest move that is never
 * dropped, about 32 px at 720p; 0.2 s was dropped in half of the tries. */
#define V380_PTZ_STEP_MS 300u

typedef enum {
    V380_PTZ_STOP = 0,
    V380_PTZ_RIGHT,
    V380_PTZ_LEFT,
    V380_PTZ_UP,
    V380_PTZ_DOWN,
    V380_PTZ_CMD_COUNT
} v380_ptz_cmd;

typedef enum {
    V380_PTZ_OK = 0,
    V380_PTZ_E_PARAM,
    V380_PTZ_E_UNSUPPORTED, /* camera did not advertise PTZ capability */
    V380_PTZ_E_NO_STREAM,   /* no active STREAMING connection on camera */
    V380_PTZ_E_RATE_LIMIT,  /* exceeded 5 commands/s rate limit */
    V380_PTZ_E_QUEUE_FULL   /* bounded 8-entry command queue is full */
} v380_ptz_err;

typedef struct {
    v380_ptz_cmd cmds[V380_PTZ_QUEUE_DEPTH];
    uint32_t head;
    uint32_t count;
    /* In-flight 16-byte wire frame for nonblocking partial writes. */
    uint8_t tx_buf[V380_PTZ_FRAME_SIZE];
    size_t tx_off;
    size_t tx_len;
    /* Exact 1 s sliding window of the last V380_PTZ_RATE_LIMIT external
     * command timestamps (monotonic ms). */
    uint64_t rate_ts[V380_PTZ_RATE_LIMIT];
    uint32_t rate_head;
    uint32_t rate_count;
    bool moving;
    uint64_t commands_total; /* accepted PTZ commands */
    uint64_t dropped_total;  /* rejected/rate-limited/dropped commands */
} v380_ptz_queue;

/* Writes the exact 16-byte wire frame for cmd (docs/PROTOCOL.md section 9). */
[[nodiscard]] bool v380_ptz_build_frame(v380_ptz_cmd cmd,
                                        uint8_t out[V380_PTZ_FRAME_SIZE]);

/* Maps ONVIF ContinuousMove PanTilt (x, y) velocity to a V380 direction or
 * STOP (when inside the deadzone). Dominant axis wins. */
v380_ptz_cmd v380_ptz_from_velocity(double x, double y);

/* Human-readable name for logs ("stop", "right", "left", "up", "down"). */
const char *v380_ptz_cmd_name(v380_ptz_cmd cmd);

/* Resets queue entries, rate history, and counters. */
void v380_ptz_queue_init(v380_ptz_queue *q);

/* Drops pending queued commands and clears moving state (used when the active
 * media connection ends); preserves cumulative counters and rate history. */
void v380_ptz_queue_clear(v380_ptz_queue *q);

/* Enqueues a client-initiated command subject to the 5 commands/s rate limit
 * and 8-entry depth cap. STOP bypasses the rate limit, does not consume a rate
 * slot, and cancels pending queued moves first so an explicit stop takes
 * effect immediately. */
[[nodiscard]] v380_ptz_err v380_ptz_queue_push(v380_ptz_queue *q,
                                               v380_ptz_cmd cmd,
                                               uint64_t now_ms);

/* Enqueues an internal auto-stop (bypasses rate limit and evicts any unstarted
 * queued moves so motors always stop on timeout). */
void v380_ptz_queue_push_autostop(v380_ptz_queue *q);

/* Enqueues a 10 Hz repeat frame for an active ContinuousMove (bypasses rate
 * limit; no-op if a frame is already queued or in flight). */
void v380_ptz_queue_push_repeat(v380_ptz_queue *q, v380_ptz_cmd cmd);

/* Ensures q->tx_buf holds the next pending 16-byte frame; returns true when
 * bytes are ready to write (q->tx_off < q->tx_len). */
[[nodiscard]] bool v380_ptz_queue_prepare_tx(v380_ptz_queue *q);

/* Advances tx_off after writing n bytes; clears tx_len when the 16-byte frame
 * finishes on the wire. */
void v380_ptz_queue_advance_tx(v380_ptz_queue *q, size_t n);

/* True while a frame is in flight or queued. */
bool v380_ptz_queue_has_pending(const v380_ptz_queue *q);

#endif /* V380_PTZ_H */
