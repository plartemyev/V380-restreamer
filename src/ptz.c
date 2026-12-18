/* SPDX-License-Identifier: GPL-2.0-only */

/* PTZ wire frames, velocity mapping, bounded queue, and 5 cmd/s sliding-window
 * rate limiter (docs/PROTOCOL.md section 9, PLAN.md section 12.3). */

#include "v380/ptz.h"

#include "v380/assert.h"

#include <string.h>

/* Exact 16-byte wire frames from docs/PROTOCOL.md section 9, captured from the
 * official app on 2026-12-14. Right is 0xea and left is 0xe9; up is 0xeb and
 * down is 0xec; stop is neutral 0xe8/0xe8. Byte 14 is the step selector: these
 * frames use step 0 (the app's press-and-hold / ContinuousMove mode). */
static const uint8_t v380_ptz_frames[V380_PTZ_CMD_COUNT][V380_PTZ_FRAME_SIZE] = {
    [V380_PTZ_STOP] = {0xaa, 0x00, 0x00, 0x00, 0xe8, 0x03, 0xe8, 0x03,
                       0xe8, 0x03, 0xe8, 0x03, 0x00, 0x00, 0x00, 0x00},
    [V380_PTZ_RIGHT] = {0xaa, 0x00, 0x00, 0x00, 0xe8, 0x03, 0xe8, 0x03,
                        0xea, 0x03, 0xe8, 0x03, 0x00, 0x00, 0x00, 0x00},
    [V380_PTZ_LEFT] = {0xaa, 0x00, 0x00, 0x00, 0xe8, 0x03, 0xe8, 0x03,
                       0xe9, 0x03, 0xe8, 0x03, 0x00, 0x00, 0x00, 0x00},
    [V380_PTZ_UP] = {0xaa, 0x00, 0x00, 0x00, 0xe8, 0x03, 0xe8, 0x03,
                     0xe8, 0x03, 0xeb, 0x03, 0x00, 0x00, 0x00, 0x00},
    [V380_PTZ_DOWN] = {0xaa, 0x00, 0x00, 0x00, 0xe8, 0x03, 0xe8, 0x03,
                       0xe8, 0x03, 0xec, 0x03, 0x00, 0x00, 0x00, 0x00},
};

static const char *const v380_ptz_names[V380_PTZ_CMD_COUNT] = {
    [V380_PTZ_STOP] = "stop",
    [V380_PTZ_RIGHT] = "right",
    [V380_PTZ_LEFT] = "left",
    [V380_PTZ_UP] = "up",
    [V380_PTZ_DOWN] = "down",
};

bool v380_ptz_build_frame(v380_ptz_cmd cmd, uint8_t out[V380_PTZ_FRAME_SIZE])
{
    if (!V380_ASSERT(out != NULL) ||
        !V380_ASSERT((cmd >= V380_PTZ_STOP) && (cmd < V380_PTZ_CMD_COUNT))) {
        return false;
    }
    (void)memcpy(out, v380_ptz_frames[(size_t)cmd], V380_PTZ_FRAME_SIZE);
    return true;
}

v380_ptz_cmd v380_ptz_from_velocity(double x, double y)
{
    double ax = (x < 0.0) ? -x : x;
    double ay = (y < 0.0) ? -y : y;
    const double deadzone = 1e-6;
    if ((ax < deadzone) && (ay < deadzone)) {
        return V380_PTZ_STOP;
    }
    if (ax >= ay) {
        return (x > 0.0) ? V380_PTZ_RIGHT : V380_PTZ_LEFT;
    }
    return (y > 0.0) ? V380_PTZ_UP : V380_PTZ_DOWN;
}

const char *v380_ptz_cmd_name(v380_ptz_cmd cmd)
{
    if (!V380_ASSERT((cmd >= V380_PTZ_STOP) && (cmd < V380_PTZ_CMD_COUNT))) {
        return "invalid";
    }
    return v380_ptz_names[(size_t)cmd];
}

void v380_ptz_queue_init(v380_ptz_queue *q)
{
    if (!V380_ASSERT(q != NULL)) {
        return;
    }
    (void)memset(q, 0, sizeof(*q));
}

void v380_ptz_queue_clear(v380_ptz_queue *q)
{
    if (!V380_ASSERT(q != NULL)) {
        return;
    }
    q->head = 0u;
    q->count = 0u;
    q->tx_off = 0u;
    q->tx_len = 0u;
    q->moving = false;
}

/* Evicts rate timestamps older than the 1 s sliding window. */
static void prune_rate(v380_ptz_queue *q, uint64_t now_ms)
{
    if (!V380_ASSERT(q != NULL) ||
        !V380_ASSERT(q->rate_count <= V380_PTZ_RATE_LIMIT)) {
        return;
    }
    for (uint32_t i = 0u; (i < V380_PTZ_RATE_LIMIT) && (q->rate_count > 0u);
         i++) {
        uint64_t oldest = q->rate_ts[q->rate_head];
        if ((now_ms >= oldest) &&
            ((now_ms - oldest) < (uint64_t)V380_PTZ_RATE_WINDOW_MS)) {
            break;
        }
        q->rate_head = (q->rate_head + 1u) % V380_PTZ_RATE_LIMIT;
        q->rate_count--;
    }
}

v380_ptz_err v380_ptz_queue_push(v380_ptz_queue *q, v380_ptz_cmd cmd,
                                 uint64_t now_ms)
{
    if (!V380_ASSERT(q != NULL) ||
        !V380_ASSERT((cmd >= V380_PTZ_STOP) && (cmd < V380_PTZ_CMD_COUNT)) ||
        !V380_ASSERT(q->count <= V380_PTZ_QUEUE_DEPTH)) {
        return V380_PTZ_E_PARAM;
    }
    if (cmd == V380_PTZ_STOP) {
        /* An explicit STOP supersedes any unstarted move commands in queue
         * and bypasses the rate limit so a release always stops the motor. */
        q->head = 0u;
        q->count = 0u;
    } else {
        prune_rate(q, now_ms);
        if (q->rate_count >= V380_PTZ_RATE_LIMIT) {
            q->dropped_total++;
            return V380_PTZ_E_RATE_LIMIT;
        }
        if (q->count >= V380_PTZ_QUEUE_DEPTH) {
            q->dropped_total++;
            return V380_PTZ_E_QUEUE_FULL;
        }
        uint32_t rslot = (q->rate_head + q->rate_count) % V380_PTZ_RATE_LIMIT;
        q->rate_ts[rslot] = now_ms;
        q->rate_count++;
    }
    uint32_t slot = (q->head + q->count) % V380_PTZ_QUEUE_DEPTH;
    q->cmds[slot] = cmd;
    q->count++;
    q->moving = (cmd != V380_PTZ_STOP);
    q->commands_total++;
    return V380_PTZ_OK;
}

void v380_ptz_queue_push_autostop(v380_ptz_queue *q)
{
    if (!V380_ASSERT(q != NULL)) {
        return;
    }
    q->head = 0u;
    q->cmds[0] = V380_PTZ_STOP;
    q->count = 1u;
    q->moving = false;
    q->commands_total++;
}

void v380_ptz_queue_push_repeat(v380_ptz_queue *q, v380_ptz_cmd cmd)
{
    if (!V380_ASSERT(q != NULL) ||
        !V380_ASSERT((cmd > V380_PTZ_STOP) && (cmd < V380_PTZ_CMD_COUNT))) {
        return;
    }
    if ((q->count > 0u) || (q->tx_off < q->tx_len)) {
        return;
    }
    q->head = 0u;
    q->cmds[0] = cmd;
    q->count = 1u;
    q->moving = true;
}

bool v380_ptz_queue_prepare_tx(v380_ptz_queue *q)
{
    if (!V380_ASSERT(q != NULL) ||
        !V380_ASSERT(q->tx_off <= q->tx_len) ||
        !V380_ASSERT(q->count <= V380_PTZ_QUEUE_DEPTH)) {
        return false;
    }
    if (q->tx_off < q->tx_len) {
        return true;
    }
    if (q->count == 0u) {
        return false;
    }
    v380_ptz_cmd cmd = q->cmds[q->head];
    q->head = (q->head + 1u) % V380_PTZ_QUEUE_DEPTH;
    q->count--;
    if (!v380_ptz_build_frame(cmd, q->tx_buf)) {
        return false;
    }
    q->tx_off = 0u;
    q->tx_len = V380_PTZ_FRAME_SIZE;
    return true;
}

void v380_ptz_queue_advance_tx(v380_ptz_queue *q, size_t n)
{
    if (!V380_ASSERT(q != NULL) ||
        !V380_ASSERT(n <= (q->tx_len - q->tx_off))) {
        return;
    }
    q->tx_off += n;
    if (q->tx_off == q->tx_len) {
        q->tx_off = 0u;
        q->tx_len = 0u;
    }
}

bool v380_ptz_queue_has_pending(const v380_ptz_queue *q)
{
    if (!V380_ASSERT(q != NULL)) {
        return false;
    }
    return (q->tx_off < q->tx_len) || (q->count > 0u);
}
