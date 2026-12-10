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
 * rule 9). One camera uses one watcher and at most one outstanding timer,
 * both keyed by the camera index. */
typedef enum {
    V380_LK_CAMERA = 1, /* camera socket readiness; id = camera index */
    V380_LK_TIMER       /* timer expiry; id = camera index */
} v380_loop_kind;

/* Readiness interest flags passed to v380_loop_watch()/watch_set() and
 * reported to dispatch; error/hangup conditions are always reported with
 * V380_LO_ERROR regardless of the requested interest. */
#define V380_LO_IN 0x1u
#define V380_LO_OUT 0x2u
#define V380_LO_ERROR 0x4u

/* Capacities sized from the PLAN.md section 13.3 limits (16 cameras with
 * per-stream sockets, 64 RTSP clients, 32 HTTP connections, listeners);
 * sized generously so later milestones need no capacity rework. */
#define V380_LOOP_MAX_WATCHERS 128
#define V380_LOOP_MAX_TIMERS 64
#define V380_LOOP_MAX_TIMERS_PER_WAKE 64

/* Creates the reactor, blocks SIGTERM/SIGINT/SIGHUP process-wide, and
 * registers a signalfd. Returns NULL on failure (errno set); startup failure
 * paths restore the previous signal mask before returning. On success the
 * mask stays blocked until process exit so shutdown cannot race teardown. */
[[nodiscard]] v380_loop *v380_loop_new(void);

void v380_loop_free(v380_loop *loop);

/* Runs until a tracked signal arrives (or v380_loop_stop was called).
 * Returns 0 on clean stop, negative errno on epoll failure. */
[[nodiscard]] int v380_loop_run(v380_loop *loop);

/* Safe from the same thread only; takes effect before the next wait. */
void v380_loop_stop(v380_loop *loop);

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
 * Returns an integer handle (>= 0) or a negative errno. One timer per
 * (kind, id) pair; the callee enforces this via the service state. */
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
