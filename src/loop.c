/* SPDX-License-Identifier: GPL-2.0-only */

#include "v380/loop.h"

#include "v380/assert.h"

#include <errno.h>
#include <signal.h>
#include <stdlib.h>
#include <string.h>
#include <sys/epoll.h>
#include <sys/signalfd.h>
#include <unistd.h>

#define V380_LOOP_MAX_EVENTS 64
#define V380_LOOP_MAX_SIGNAL_DRAIN 16
#define V380_LOOP_MAX_EINTR 1024

static const int v380_loop_signals[] = { SIGTERM, SIGINT, SIGHUP };
#define V380_LOOP_SIGNAL_COUNT \
    (sizeof(v380_loop_signals) / sizeof(v380_loop_signals[0]))

struct v380_loop {
    int epfd;
    int sigfd;
    bool stop;
    int last_signal;
    sigset_t saved_mask;
    bool mask_saved;
};

/* Builds the tracked-signal mask once; every call site checks the result, so
 * no sigemptyset()/sigaddset() return value is discarded (rule 7). */
static bool v380_loop_build_mask(sigset_t *mask)
{
    if (!V380_ASSERT(mask != NULL)) {
        return false;
    }
    if (sigemptyset(mask) != 0) {
        return false;
    }
    for (size_t i = 0; i < V380_LOOP_SIGNAL_COUNT; i++) {
        if (sigaddset(mask, v380_loop_signals[i]) != 0) {
            return false;
        }
    }
    if (!V380_ASSERT(sigismember(mask, SIGTERM) == 1)) {
        return false;
    }
    return true;
}

static bool v380_loop_block(const sigset_t *mask, sigset_t *old)
{
    if (!V380_ASSERT(mask != NULL) || !V380_ASSERT(old != NULL)) {
        return false;
    }
    return pthread_sigmask(SIG_BLOCK, mask, old) == 0;
}

/* Restores the mask captured before blocking. Used only on startup failure
 * paths: after a successful start the mask stays blocked until process exit,
 * so a shutdown signal cannot terminate the process mid-teardown. */
static void v380_loop_restore_mask(v380_loop *l)
{
    if (!V380_ASSERT(l != NULL)) {
        return;
    }
    if (l->mask_saved) {
        if (pthread_sigmask(SIG_SETMASK, &l->saved_mask, NULL) != 0) {
            return; /* teardown path: no recovery and no safe log target */
        }
        l->mask_saved = false;
    }
}

/* Drains at most a bounded number of queued signal records per wake so the
 * loop stays statically bounded (rule 2); leftovers are picked up next time
 * the signalfd becomes readable. The first signal is kept as the reason for
 * the shutdown; later records in the same burst do not overwrite it. */
static void v380_loop_drain_signals(v380_loop *l)
{
    if (!V380_ASSERT(l != NULL) || !V380_ASSERT(l->sigfd >= 0)) {
        return;
    }
    for (int i = 0; i < V380_LOOP_MAX_SIGNAL_DRAIN; i++) {
        struct signalfd_siginfo si;
        ssize_t r = read(l->sigfd, &si, sizeof(si));
        if (r != (ssize_t)sizeof(si)) {
            return; /* EAGAIN, partial record, or error: stop draining */
        }
        if (l->last_signal == 0) {
            l->last_signal = (int)si.ssi_signo;
        }
        l->stop = true;
    }
}

v380_loop *v380_loop_new(void)
{
    /* Startup-time allocation only (rule 3). */
    v380_loop *l = malloc(sizeof(*l));
    if (l == NULL) {
        return NULL;
    }
    (void)memset(l, 0, sizeof(*l));
    l->epfd = -1;
    l->sigfd = -1;

    sigset_t mask;
    if (!v380_loop_build_mask(&mask)) {
        free(l);
        return NULL;
    }
    if (!v380_loop_block(&mask, &l->saved_mask)) {
        free(l);
        return NULL;
    }
    l->mask_saved = true;

    l->epfd = epoll_create1(EPOLL_CLOEXEC);
    if (l->epfd < 0) {
        v380_loop_restore_mask(l);
        free(l);
        return NULL;
    }

    l->sigfd = signalfd(-1, &mask, SFD_CLOEXEC | SFD_NONBLOCK);
    if (l->sigfd < 0) {
        (void)close(l->epfd);
        v380_loop_restore_mask(l);
        free(l);
        return NULL;
    }

    struct epoll_event ev;
    (void)memset(&ev, 0, sizeof(ev));
    ev.events = EPOLLIN;
    ev.data.fd = l->sigfd;
    if (epoll_ctl(l->epfd, EPOLL_CTL_ADD, l->sigfd, &ev) != 0) {
        (void)close(l->sigfd);
        (void)close(l->epfd);
        v380_loop_restore_mask(l);
        free(l);
        return NULL;
    }
    return l;
}

void v380_loop_free(v380_loop *loop)
{
    if (!V380_ASSERT(loop != NULL) || !V380_ASSERT(loop->sigfd >= 0) ||
        !V380_ASSERT(loop->epfd >= 0)) {
        return;
    }
    /* close() failures on descriptors we own have no recovery path. */
    (void)close(loop->sigfd);
    (void)close(loop->epfd);
    free(loop);
}

int v380_loop_run(v380_loop *loop)
{
    if (!V380_ASSERT(loop != NULL) || !V380_ASSERT(loop->epfd >= 0) ||
        !V380_ASSERT(loop->sigfd >= 0)) {
        return -EINVAL;
    }
    if (loop->stop) {
        /* stop() was requested before this run: consume it and return. */
        loop->stop = false;
        return 0;
    }
    loop->last_signal = 0;

    unsigned eintr_streak = 0;
    /* Event-loop exception to rule 2: this loop is intentionally
     * non-terminating until a tracked signal arrives. The per-iteration work
     * is statically bounded. */
    while (!loop->stop) {
        struct epoll_event evs[V380_LOOP_MAX_EVENTS];
        int n = epoll_wait(loop->epfd, evs, V380_LOOP_MAX_EVENTS, -1);
        if (n < 0) {
            if (errno == EINTR) {
                eintr_streak++;
                if (eintr_streak > V380_LOOP_MAX_EINTR) {
                    return -EINTR; /* signal storm; bounded bailout (rule 2) */
                }
                continue;
            }
            return -errno;
        }
        eintr_streak = 0;
        for (int i = 0; i < n; i++) {
            if (evs[i].data.fd == loop->sigfd) {
                v380_loop_drain_signals(loop);
            }
        }
    }
    loop->stop = false; /* consumed; a later run waits for a fresh signal */
    return 0;
}

void v380_loop_stop(v380_loop *loop)
{
    if (!V380_ASSERT(loop != NULL) || !V380_ASSERT(loop->epfd >= 0)) {
        return;
    }
    loop->stop = true;
}

int v380_loop_last_signal(const v380_loop *loop)
{
    if (!V380_ASSERT(loop != NULL) || !V380_ASSERT(loop->sigfd >= 0)) {
        return 0;
    }
    return loop->last_signal;
}
