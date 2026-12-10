/* SPDX-License-Identifier: GPL-2.0-only */

/* Event loop skeleton (PLAN.md sections 5.2, 7).
 *
 * M0 scope: epoll + signalfd reactor with graceful shutdown. Every tracked
 * signal stops the loop for now; watcher registration, timer dispatch, and
 * the single static v380_service_dispatch() call (no function pointers,
 * rule 9) arrive with the camera/RTSP milestones. */

#ifndef V380_LOOP_H
#define V380_LOOP_H

#include <stdbool.h>

typedef struct v380_loop v380_loop;

/* Creates the reactor, blocks SIGTERM/SIGINT/SIGHUP process-wide, and
 * registers a signalfd. Returns NULL on failure (errno set). */
[[nodiscard]] v380_loop *v380_loop_new(void);

void v380_loop_free(v380_loop *loop);

/* Runs until a tracked signal arrives (or v380_loop_stop was called).
 * Returns 0 on clean stop, negative errno on epoll failure. */
[[nodiscard]] int v380_loop_run(v380_loop *loop);

/* Safe from the same thread only; takes effect before the next wait. */
void v380_loop_stop(v380_loop *loop);

/* Signal number that ended the last v380_loop_run, 0 if none. */
int v380_loop_last_signal(const v380_loop *loop);

#endif /* V380_LOOP_H */
