/* SPDX-License-Identifier: GPL-2.0-only */

/* Split from camera.c; see camera_internal.h. */

#include "camera_internal.h"

static int find_streaming_quality(const v380_camera *cam);
static bool arm_ptz_tick(v380_camera *cam, v380_loop *loop, uint32_t tick_ms);
static bool start_ptz_move(v380_camera *cam, v380_loop *loop, v380_ptz_cmd cmd,
                           uint32_t hold_ms, uint64_t now);

/* Cancels any pending per-camera PTZ auto-stop timer. */
void cancel_ptz_timer(v380_camera *cam, v380_loop *loop)
{
    if (cam->ptz_timer >= 0) {
        v380_loop_timer_cancel(loop, cam->ptz_timer);
        cam->ptz_timer = -1;
    }
}

/* Drops pending PTZ frames when the stream carrying them leaves STREAMING. */
void detach_ptz_stream(v380_camera *cam, const v380_camera_stream *st,
                       v380_loop *loop)
{
    if (cam->ptz_stream == (int)st->quality) {
        cancel_ptz_timer(cam, loop);
        v380_ptz_queue_clear(&cam->ptz);
        cam->ptz_stream = -1;
        cam->ptz_active_cmd = V380_PTZ_STOP;
        cam->ptz_deadline_ms = 0u;
    }
}

/* True while a PTZ frame has bytes already on the wire on this stream. */
bool ptz_frame_in_flight(const v380_camera *cam, const v380_camera_stream *st)
{
    return (cam->ptz_stream == (int)st->quality) && (cam->ptz.tx_off > 0u) &&
           (cam->ptz.tx_off < cam->ptz.tx_len);
}

/* Picks an active STREAMING quality index on cam, or -1 when none streams. */
static int find_streaming_quality(const v380_camera *cam)
{
    for (size_t qi = 0; qi < V380_STREAM_COUNT; qi++) {
        const v380_camera_stream *st = &cam->streams[qi];
        if ((st->state == V380_CAM_STREAMING) && (st->fd >= 0)) {
            return (int)qi;
        }
    }
    return -1;
}

/* Flushes queued 16-byte PTZ command frames onto the active media socket. */
void flush_ptz(v380_camera *cam, v380_loop *loop)
{
    int qi = cam->ptz_stream;
    if ((qi < 0) || (qi >= (int)V380_STREAM_COUNT) ||
        (cam->streams[qi].state != V380_CAM_STREAMING) ||
        (cam->streams[qi].fd < 0)) {
        qi = find_streaming_quality(cam);
        cam->ptz_stream = qi;
    }
    if (qi < 0) {
        cancel_ptz_timer(cam, loop);
        v380_ptz_queue_clear(&cam->ptz);
        return;
    }
    v380_camera_stream *st = &cam->streams[qi];
    if (audio_cmd_in_flight(st)) {
        return; /* the audio-enable writer resumes its frame first */
    }
    for (uint32_t step = 0u; step <= V380_PTZ_QUEUE_DEPTH; step++) {
        if (!v380_ptz_queue_prepare_tx(&cam->ptz)) {
            break;
        }
        size_t rem = cam->ptz.tx_len - cam->ptz.tx_off;
        size_t before = rem;
        v380_net_err rc =
            v380_net_write(st->fd, cam->ptz.tx_buf + cam->ptz.tx_off, &rem);
        v380_ptz_queue_advance_tx(&cam->ptz, before - rem);
        if (rc == V380_NET_WOULD_BLOCK) {
            if (v380_loop_watch_set(loop, st->watch_slot,
                                    V380_LO_IN | V380_LO_OUT) != 0) {
                enter_backoff(cam, st, loop, "watch_failed");
            }
            return;
        }
        if (rc != V380_NET_OK) {
            enter_backoff(cam, st, loop, "ptz_send_failed");
            return;
        }
    }
    if (!v380_ptz_queue_has_pending(&cam->ptz) && !audio_cmd_ready(st) &&
        st->watch_slot >= 0) {
        if (v380_loop_watch_set(loop, st->watch_slot, V380_LO_IN) != 0) {
            enter_backoff(cam, st, loop, "watch_failed");
        }
    }
}

/* Arms the timer that advances the active move; tick_ms is the time to its
 * next repeat or to the final stop. Returns false when no timer is free. */
static bool arm_ptz_tick(v380_camera *cam, v380_loop *loop, uint32_t tick_ms)
{
    int h = v380_loop_timer(loop, tick_ms, V380_LK_PTZ_TIMER, cam->index, 0u);
    if (h < 0) {
        v380_log(V380_LOG_WARN, V380_CAM_COMPONENT, "ptz_timer_failed",
                 "camera=%s errno=%d", cam->cfg->name, -h);
        return false;
    }
    cam->ptz_timer = h;
    return true;
}

/* Makes cmd the active move for hold_ms and arms its first repeat tick
 * (docs/PROTOCOL.md section 9: movement is driven by repeated frames).
 * Returns false when the timer cannot be armed. */
static bool start_ptz_move(v380_camera *cam, v380_loop *loop, v380_ptz_cmd cmd,
                           uint32_t hold_ms, uint64_t now)
{
    cam->ptz_active_cmd = cmd;
    cam->ptz_deadline_ms = now + (uint64_t)hold_ms;
    uint32_t tick =
        (hold_ms < V380_PTZ_REPEAT_MS) ? hold_ms : V380_PTZ_REPEAT_MS;
    return arm_ptz_tick(cam, loop, tick);
}

v380_ptz_err v380_camera_ptz_move(v380_camera *cam, v380_loop *loop,
                                  v380_ptz_cmd cmd, uint32_t stop_ms)
{
    if (cam == NULL || loop == NULL || cam->cfg == NULL ||
        (cmd < V380_PTZ_STOP || cmd >= V380_PTZ_CMD_COUNT)) {
        return V380_PTZ_E_PARAM;
    }
    int qi = find_streaming_quality(cam);
    if (qi < 0) {
        return V380_PTZ_E_NO_STREAM;
    }
    if (!cam->ptz_cap) {
        return V380_PTZ_E_UNSUPPORTED;
    }
    uint32_t hold = (stop_ms == 0u) ? V380_PTZ_STOP_DEFAULT_MS : stop_ms;
    if (hold < V380_PTZ_STOP_MIN_MS) {
        hold = V380_PTZ_STOP_MIN_MS;
    } else if (hold > V380_PTZ_STOP_MAX_MS) {
        hold = V380_PTZ_STOP_MAX_MS;
    }
    if (cam->cfg->ptz_step) {
        hold = V380_PTZ_STEP_MS; /* one press, one short step */
    }
    uint64_t now = monotonic_ms();
    v380_ptz_err rc = v380_ptz_queue_push(&cam->ptz, cmd, now);
    if (rc != V380_PTZ_OK) {
        return rc;
    }
    if (cam->ptz_stream < 0) {
        cam->ptz_stream = qi;
    }
    cancel_ptz_timer(cam, loop);
    bool moving = false;
    if (cmd != V380_PTZ_STOP) {
        moving = start_ptz_move(cam, loop, cmd, hold, now);
    }
    if (!moving) {
        /* An explicit stop is already queued. A move whose timer could not be
         * armed must not start, because nothing would end it: the neutral
         * frame takes the place of the direction frame still in the queue. */
        cam->ptz_active_cmd = V380_PTZ_STOP;
        cam->ptz_deadline_ms = 0u;
        if (cmd != V380_PTZ_STOP) {
            v380_ptz_queue_push_autostop(&cam->ptz);
        }
    }
    v380_log(V380_LOG_INFO, V380_CAM_COMPONENT, "ptz_cmd",
             "camera=%s cmd=%s stop_ms=%u", cam->cfg->name,
             v380_ptz_cmd_name(cmd), (cmd == V380_PTZ_STOP) ? 0u : hold);
    flush_ptz(cam, loop);
    return V380_PTZ_OK;
}

v380_ptz_err v380_camera_ptz_stop(v380_camera *cam, v380_loop *loop)
{
    if (cam == NULL || loop == NULL) {
        return V380_PTZ_E_PARAM;
    }
    return v380_camera_ptz_move(cam, loop, V380_PTZ_STOP, 0u);
}

void v380_camera_on_ptz_timer(v380_camera *cam, v380_loop *loop)
{
    if (cam == NULL || loop == NULL) {
        return;
    }
    cam->ptz_timer = -1; /* the fired handle is spent */
    if (find_streaming_quality(cam) < 0) {
        v380_ptz_queue_clear(&cam->ptz);
        cam->ptz_stream = -1;
        cam->ptz_active_cmd = V380_PTZ_STOP;
        cam->ptz_deadline_ms = 0u;
        return;
    }
    uint64_t now = monotonic_ms();
    if ((cam->ptz_active_cmd != V380_PTZ_STOP) &&
        (now < cam->ptz_deadline_ms)) {
        uint64_t rem = cam->ptz_deadline_ms - now;
        uint32_t tick = (rem < (uint64_t)V380_PTZ_REPEAT_MS)
                            ? (uint32_t)rem
                            : V380_PTZ_REPEAT_MS;
        if (arm_ptz_tick(cam, loop, tick)) {
            v380_ptz_queue_push_repeat(&cam->ptz, cam->ptz_active_cmd);
            flush_ptz(cam, loop);
            return;
        }
        /* No timer is left to end the move: stop it now. */
    }
    cam->ptz_active_cmd = V380_PTZ_STOP;
    cam->ptz_deadline_ms = 0u;
    v380_ptz_queue_push_autostop(&cam->ptz);
    flush_ptz(cam, loop);
}
