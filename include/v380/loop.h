/* SPDX-License-Identifier: GPL-2.0-only */

/* Event loop (PLAN.md sections 5.2, 7): epoll + signalfd reactor with a
 * fixed-capacity watcher table and an iterative timer min-heap. Readiness,
 * timer expiry, and shutdown signals are routed through exactly one static
 * call, v380_service_dispatch() (no function pointers, rule 9), which the
 * service module implements. Watcher slots and timer handles are integers;
 * epoll data carries (generation, slot), never a pointer. */

#ifndef V380_LOOP_H
#define V380_LOOP_H

#include <stdbool.h>
#include <stdint.h>

typedef struct v380_loop v380_loop;

/* Closed event-kind enum for dispatch routing (PLAN.md section 16.1
 * rule 9). A camera stream (per quality) uses one watcher for its media
 * socket, one for its control channel, and at most one outstanding timer of
 * each kind; its id is the stream slot: camera index *
 * V380_STREAM_COUNT + quality. An RTSP client uses one watcher for its
 * control connection, up to two for its UDP RTCP sockets (one per set-up
 * track under UDP transport), and at most one timer; its id is the client
 * slot. */
typedef enum {
    V380_LK_CAMERA = 1,     /* camera socket readiness; id = stream slot */
    V380_LK_TIMER,          /* camera timer expiry; id = stream slot */
    V380_LK_CAMERA_CTRL,    /* camera control-channel readiness; id = stream slot */
    V380_LK_CTRL_TIMER,     /* camera control-channel heartbeat; id = stream slot */
    V380_LK_AUDIO_CMD_TIMER, /* camera delayed audio-enable; id = stream slot */
    V380_LK_PTZ_TIMER,      /* camera PTZ auto-stop timer; id = camera index */
    V380_LK_RTSP_LISTENER,  /* RTSP listener readiness; id = 0 */
    V380_LK_RTSP_CLIENT,    /* RTSP control socket; id = client slot */
    V380_LK_RTSP_RTCP,      /* RTSP UDP RTCP socket (any track); id = client slot */
    V380_LK_RTSP_TIMER,     /* RTSP client timer expiry; id = client slot */
    V380_LK_HTTP_LISTENER,  /* HTTP/ONVIF listener readiness; id = 0 */
    V380_LK_HTTP_CLIENT,    /* HTTP/ONVIF client socket; id = client slot */
    V380_LK_HTTP_TIMER,     /* HTTP/ONVIF client timeout; id = client slot */
    V380_LK_STATS_TIMER,    /* periodic service stats summary; id = 0 */
    V380_LK_WATCHDOG_TIMER  /* systemd watchdog ping; id = 0 */
} v380_loop_kind;

/* Readiness interest flags passed to v380_loop_watch()/watch_set() and
 * reported to dispatch; error/hangup conditions are always reported with
 * V380_LO_ERROR regardless of the requested interest. */
#define V380_LO_IN 0x1u
#define V380_LO_OUT 0x2u
#define V380_LO_ERROR 0x4u

/* Capacities sized from the PLAN.md section 13.3 limits: 16 cameras x 2
 * stream sockets (32) + 32 control channels + 64 RTSP clients with a control
 * socket and up to two UDP RTCP sockets for video and audio (192) + 32 HTTP
 * connections + 2 listeners = 290 watchers, with headroom. 256 timer slots
 * cover 32 camera streams + 32 control heartbeats + 32 delayed audio-enable
 * commands + 16 PTZ auto-stop timers + 64 RTSP clients + 32 HTTP clients +
 * periodic stats housekeeping + watchdog ping (210) with headroom. */
#define V380_LOOP_MAX_WATCHERS 320
#define V380_LOOP_MAX_TIMERS 256
#define V380_LOOP_MAX_TIMERS_PER_WAKE 64

/* Creates the reactor, blocks SIGTERM/SIGINT/SIGHUP process-wide, ignores
 * SIGPIPE (broken camera/client sockets must surface as write errors, not
 * kill the process), and registers a signalfd. Returns NULL on failure
 * (errno set); startup failure paths restore the previous signal mask
 * before returning. On success the mask stays blocked until process exit so
 * shutdown cannot race teardown. */
[[nodiscard]] v380_loop *v380_loop_new(void);

void v380_loop_free(v380_loop *loop);

/* Runs until a tracked signal arrives (or v380_loop_stop/abort was called).
 * Returns 0 on a clean stop, the abort code after v380_loop_abort, or a
 * negative errno on epoll failure. */
[[nodiscard]] int v380_loop_run(v380_loop *loop);

/* Requests a clean stop (run returns 0). Safe from the same thread only;
 * takes effect before the next wait. */
void v380_loop_stop(v380_loop *loop);

/* Requests shutdown with a failure code: the run loop stops after the
 * current dispatch and v380_loop_run() returns rc. Used for fatal resource
 * conditions (for example a timer-table exhaustion on a liveness-critical
 * retry) so the process exits non-zero instead of stalling silently. rc
 * must be non-zero; use v380_loop_stop() for a clean shutdown. */
void v380_loop_abort(v380_loop *loop, int rc);

/* First signal number received in the last v380_loop_run, 0 if none. A
 * queued burst reports the signal that started the shutdown, not the last
 * record drained. */
int v380_loop_last_signal(const v380_loop *loop);

/* Registers fd with interest flags; returns the watcher slot (>= 0) or a
 * negative errno. The caller keeps fd ownership and must unwatch (and close)
 * it before the loop is freed. */
[[nodiscard]] int v380_loop_watch(v380_loop *loop, int fd, v380_loop_kind kind,
                                  uint32_t id, uint32_t events);

/* Changes the interest flags of a slot (EPOLL_CTL_MOD); negative errno on
 * failure. */
[[nodiscard]] int v380_loop_watch_set(v380_loop *loop, int slot,
                                      uint32_t events);

/* Removes a slot. Must be called before the fd is closed so no stale event
 * for a reused slot can be dispatched. */
void v380_loop_unwatch(v380_loop *loop, int slot);

/* Arms a timer expiring delay_ms from now; period_ms > 0 re-arms forever.
 * Returns an integer handle (>= 0) or a negative errno. The service state
 * keeps at most one outstanding timer per (kind, id); the loop itself does
 * not enforce that uniqueness. */
[[nodiscard]] int v380_loop_timer(v380_loop *loop, uint32_t delay_ms,
                                  v380_loop_kind kind, uint32_t id,
                                  uint32_t period_ms);

/* Cancels a handle; stale and already-fired handles are ignored so callers
 * can cancel unconditionally. */
void v380_loop_timer_cancel(v380_loop *loop, int handle);

/* The single static dispatch target (rule 9): called by the loop for socket
 * readiness and timer expiry; implemented by src/service.c. */
void v380_service_dispatch(v380_loop_kind kind, uint32_t id, uint32_t events);

#endif /* V380_LOOP_H */
