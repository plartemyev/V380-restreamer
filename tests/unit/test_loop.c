/* SPDX-License-Identifier: GPL-2.0-only */

/* Event loop unit tests (PLAN.md sections 7, 17): signal shutdown plus the
 * M1 watcher table and timer heap. The test provides its own stub
 * v380_service_dispatch (the loop header declares it; the service module is
 * not linked here), which records the routed events. */

#include "test_util.h"
#include "v380/loop.h"

#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <string.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

#define MAX_EVENTS 64
/* Timer tests bound the wait so a broken loop fails instead of hanging. */
#define TIMER_DELAY_MS 20
#define TIMER_TIMEOUT_MS 2000

/* --- dispatch stub ------------------------------------------------------- */

static v380_loop *stub_loop = NULL;
static int stub_count = 0;
static int stub_abort_rc = 0;
/* Number of TIMER dispatches after which the stub stops the loop. */
static int stub_stop_after_timers = 1;
static v380_loop_kind stub_kind[MAX_EVENTS];
static uint32_t stub_id[MAX_EVENTS];
static uint32_t stub_events[MAX_EVENTS];

void v380_service_dispatch(v380_loop_kind kind, uint32_t id, uint32_t events)
{
    if (stub_count < MAX_EVENTS) {
        stub_kind[stub_count] = kind;
        stub_id[stub_count] = id;
        stub_events[stub_count] = events;
        stub_count++;
    }
    /* Bounded test runs: after N routed timers, stop the loop. */
    if ((stub_loop != NULL) && (kind == V380_LK_TIMER)) {
        if (stub_count >= stub_stop_after_timers) {
            if (stub_abort_rc != 0) {
                v380_loop_abort(stub_loop, stub_abort_rc);
            } else {
                v380_loop_stop(stub_loop);
            }
        }
    }
}

static void reset_stub(v380_loop *l)
{
    stub_loop = l;
    stub_count = 0;
    stub_abort_rc = 0;
    stub_stop_after_timers = 1;
    (void)memset(stub_kind, 0, sizeof(stub_kind));
    (void)memset(stub_id, 0, sizeof(stub_id));
    (void)memset(stub_events, 0, sizeof(stub_events));
}

static int64_t now_ms(void)
{
    struct timespec ts;
    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0) {
        return 0;
    }
    return ((int64_t)ts.tv_sec * 1000) + (ts.tv_nsec / 1000000);
}

/* --- signal tests (M0 behavior preserved) -------------------------------- */

static int fresh_loop_state(void)
{
    v380_loop *l = v380_loop_new();
    CHECK(l != NULL);
    CHECK(v380_loop_last_signal(l) == 0);
    v380_loop_free(l);
    return 0;
}

static int sigpipe_ignored(void)
{
    v380_loop *l = v380_loop_new();
    CHECK(l != NULL);
    struct sigaction sa;
    CHECK(sigaction(SIGPIPE, NULL, &sa) == 0);
    CHECK(sa.sa_handler == SIG_IGN);
    v380_loop_free(l);
    return 0;
}

static int signal_stop(void)
{
    v380_loop *l = v380_loop_new();
    CHECK(l != NULL);
    reset_stub(l);
    CHECK(raise(SIGTERM) == 0);
    CHECK(v380_loop_run(l) == 0);
    CHECK(v380_loop_last_signal(l) == SIGTERM);
    CHECK(stub_count == 0);
    v380_loop_free(l);
    return 0;
}

static int sigint_and_sighup(void)
{
    v380_loop *l = v380_loop_new();
    CHECK(l != NULL);
    reset_stub(l);
    CHECK(raise(SIGINT) == 0);
    CHECK(v380_loop_run(l) == 0);
    CHECK(v380_loop_last_signal(l) == SIGINT);
    CHECK(raise(SIGHUP) == 0);
    CHECK(v380_loop_run(l) == 0);
    CHECK(v380_loop_last_signal(l) == SIGHUP);
    v380_loop_free(l);
    return 0;
}

static int termination_wins_over_reload(void)
{
    v380_loop *l = v380_loop_new();
    CHECK(l != NULL);
    reset_stub(l);
    CHECK(raise(SIGHUP) == 0);
    CHECK(raise(SIGTERM) == 0);
    CHECK(v380_loop_run(l) == 0);
    CHECK(v380_loop_last_signal(l) == SIGTERM);
    v380_loop_free(l);
    return 0;
}

static int stop_before_run(void)
{
    v380_loop *l = v380_loop_new();
    CHECK(l != NULL);
    reset_stub(l);
    v380_loop_stop(l);
    CHECK(v380_loop_run(l) == 0); /* returns without waiting */
    CHECK(v380_loop_last_signal(l) == 0);
    v380_loop_free(l);
    return 0;
}

/* --- watcher table -------------------------------------------------------- */

static int set_nonblocking(int fd)
{
    int fl = fcntl(fd, F_GETFL, 0);
    if ((fl < 0) || (fcntl(fd, F_SETFL, fl | O_NONBLOCK) != 0)) {
        return -1;
    }
    return 0;
}

static int watcher_socket_event(void)
{
    int fds[2];
    CHECK(socketpair(AF_UNIX, SOCK_STREAM, 0, fds) == 0);
    CHECK(set_nonblocking(fds[0]) == 0);
    CHECK(set_nonblocking(fds[1]) == 0);
    v380_loop *l = v380_loop_new();
    CHECK(l != NULL);
    reset_stub(l);
    int slot = v380_loop_watch(l, fds[1], V380_LK_CAMERA, 7u, V380_LO_IN);
    CHECK(slot >= 0);
    /* MOD on a live slot must succeed. */
    CHECK(v380_loop_watch_set(l, slot, V380_LO_IN) == 0);
    CHECK(write(fds[0], "x", 1) == 1);
    CHECK(raise(SIGINT) == 0); /* bounded run: signalfd stops the loop */
    CHECK(v380_loop_run(l) == 0);
    CHECK(stub_count == 1);
    CHECK(stub_kind[0] == V380_LK_CAMERA);
    CHECK(stub_id[0] == 7u);
    CHECK((stub_events[0] & V380_LO_IN) != 0);

    /* After unwatch, the same fd produces no dispatches. */
    v380_loop_unwatch(l, slot);
    reset_stub(l);
    CHECK(write(fds[0], "y", 1) == 1);
    CHECK(raise(SIGINT) == 0);
    CHECK(v380_loop_run(l) == 0);
    CHECK(stub_count == 0);
    CHECK(v380_loop_last_signal(l) == SIGINT);

    v380_loop_unwatch(l, slot); /* double unwatch is a no-op */
    CHECK(v380_loop_watch_set(l, slot, V380_LO_IN) != 0); /* invalid slot */
    (void)close(fds[0]);
    (void)close(fds[1]);
    v380_loop_free(l);
    return 0;
}

/* --- timers --------------------------------------------------------------- */

static int timer_fires(void)
{
    v380_loop *l = v380_loop_new();
    CHECK(l != NULL);
    reset_stub(l);
    int64_t t0 = now_ms();
    int h = v380_loop_timer(l, TIMER_DELAY_MS, V380_LK_TIMER, 3u, 0);
    CHECK(h >= 0);
    CHECK(v380_loop_run(l) == 0);
    int64_t elapsed = now_ms() - t0;
    CHECK(stub_count == 1);
    CHECK(stub_kind[0] == V380_LK_TIMER);
    CHECK(stub_id[0] == 3u);
    CHECK((elapsed >= TIMER_DELAY_MS - 5) && (elapsed < TIMER_TIMEOUT_MS));
    /* Cancelling a fired one-shot handle is a no-op. */
    v380_loop_timer_cancel(l, h);
    v380_loop_free(l);
    return 0;
}

static int timer_cancel(void)
{
    v380_loop *l = v380_loop_new();
    CHECK(l != NULL);
    reset_stub(l);
    int ha = v380_loop_timer(l, TIMER_DELAY_MS, V380_LK_TIMER, 1u, 0);
    CHECK(ha >= 0);
    v380_loop_timer_cancel(l, ha);
    int hb = v380_loop_timer(l, TIMER_DELAY_MS * 2, V380_LK_TIMER, 2u, 0);
    CHECK(hb >= 0);
    CHECK(v380_loop_run(l) == 0);
    CHECK(stub_count == 1);
    CHECK(stub_id[0] == 2u);
    /* Stale handles are ignored. */
    v380_loop_timer_cancel(l, ha);
    v380_loop_timer_cancel(l, -1);
    v380_loop_free(l);
    return 0;
}

static int timer_periodic(void)
{
    v380_loop *l = v380_loop_new();
    CHECK(l != NULL);
    reset_stub(l);
    int h = v380_loop_timer(l, TIMER_DELAY_MS, V380_LK_TIMER, 5u,
                            TIMER_DELAY_MS);
    CHECK(h >= 0);
    /* Watchdog: SIGALRM is not tracked by the loop, so a hung run is
     * killed by the default disposition instead of blocking forever. */
    CHECK(alarm(1) == 0);
    CHECK(v380_loop_run(l) == 0);
    /* The stub stops at the first timer, so exactly one dispatch happened
     * even though the timer is periodic. */
    CHECK(stub_count == 1);
    CHECK(stub_id[0] == 5u);
    v380_loop_timer_cancel(l, h);
    CHECK(alarm(0) == 1); /* cancel the hard bound */
    v380_loop_free(l);
    return 0;
}

static int timer_abort(void)
{
    v380_loop *l = v380_loop_new();
    CHECK(l != NULL);
    reset_stub(l);
    stub_abort_rc = -ENOSPC;
    CHECK(v380_loop_timer(l, TIMER_DELAY_MS, V380_LK_TIMER, 4u, 0) >= 0);
    CHECK(v380_loop_run(l) == -ENOSPC);
    CHECK(stub_count == 1);
    CHECK(stub_id[0] == 4u);
    v380_loop_free(l);
    return 0;
}

static int abort_before_run(void)
{
    v380_loop *l = v380_loop_new();
    CHECK(l != NULL);
    reset_stub(l);
    v380_loop_abort(l, -EIO);
    CHECK(v380_loop_run(l) == -EIO);
    CHECK(v380_loop_last_signal(l) == 0);
    /* The abort was consumed; a later run is a clean stop again. */
    CHECK(raise(SIGINT) == 0);
    CHECK(v380_loop_run(l) == 0);
    CHECK(v380_loop_last_signal(l) == SIGINT);
    v380_loop_free(l);
    return 0;
}

/* The timer table must hold one timer per camera stream/client (128 slots)
 * and report ENOSPC beyond it; the integer handle layout must stay valid
 * across the full slot range. */
static int timer_capacity(void)
{
    v380_loop *l = v380_loop_new();
    CHECK(l != NULL);
    reset_stub(l);
    int handles[V380_LOOP_MAX_TIMERS];
    for (int i = 0; i < V380_LOOP_MAX_TIMERS; i++) {
        handles[i] = v380_loop_timer(l, 60000u, V380_LK_TIMER, (uint32_t)i, 0);
        CHECK(handles[i] >= 0);
    }
    CHECK(v380_loop_timer(l, 60000u, V380_LK_TIMER, 0u, 0) == -ENOSPC);
    for (int i = 0; i < V380_LOOP_MAX_TIMERS; i++) {
        v380_loop_timer_cancel(l, handles[i]);
    }
    /* After cancelling every handle the table accepts new timers again. */
    int h = v380_loop_timer(l, TIMER_DELAY_MS, V380_LK_TIMER, 0u, 0);
    CHECK(h >= 0);
    v380_loop_timer_cancel(l, h);
    v380_loop_free(l);
    return 0;
}

/* Cancelling a timer whose heap entry sits above entries with later
 * deadlines must keep the min-heap ordered: the remaining timers fire in
 * deadline order. Regression for the heap_remove_idx ordering bug, where
 * the entry moved into the hole was never sifted down past smaller
 * children, the earliest remaining timer fired late, and a later timer
 * dispatched first. */
static int timer_cancel_order(void)
{
    v380_loop *l = v380_loop_new();
    CHECK(l != NULL);
    reset_stub(l);
    stub_stop_after_timers = 2;
    int h1 = v380_loop_timer(l, TIMER_DELAY_MS, V380_LK_TIMER, 1u, 0);
    int h2 = v380_loop_timer(l, TIMER_DELAY_MS * 2, V380_LK_TIMER, 2u, 0);
    int h3 = v380_loop_timer(l, TIMER_DELAY_MS * 3, V380_LK_TIMER, 3u, 0);
    CHECK((h1 >= 0) && (h2 >= 0) && (h3 >= 0));
    v380_loop_timer_cancel(l, h1);
    CHECK(alarm(1) == 0);
    CHECK(v380_loop_run(l) == 0);
    CHECK(alarm(0) == 1); /* cancel the hard bound */
    CHECK(stub_count == 2);
    CHECK(stub_id[0] == 2u); /* earliest remaining deadline first */
    CHECK(stub_id[1] == 3u);
    v380_loop_free(l);
    return 0;
}

int main(void)
{
    RUN(fresh_loop_state);
    RUN(sigpipe_ignored);
    RUN(signal_stop);
    RUN(sigint_and_sighup);
    RUN(termination_wins_over_reload);
    RUN(stop_before_run);
    RUN(watcher_socket_event);
    RUN(timer_fires);
    RUN(timer_cancel);
    RUN(timer_cancel_order);
    RUN(timer_periodic);
    RUN(timer_abort);
    RUN(abort_before_run);
    RUN(timer_capacity);
    return test_report();
}
