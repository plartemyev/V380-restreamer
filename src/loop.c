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
};

static bool v380_loop_block_signals(void)
{
    sigset_t mask;
    if (sigemptyset(&mask) != 0) {
        return false;
    }
    for (size_t i = 0; i < V380_LOOP_SIGNAL_COUNT; i++) {
        if (sigaddset(&mask, v380_loop_signals[i]) != 0) {
            return false;
        }
    }
    return pthread_sigmask(SIG_BLOCK, &mask, NULL) == 0;
}

/* Drains at most a bounded number of queued signal records per wake so the
 * loop stays statically bounded (rule 2); leftovers are picked up next time
 * the signalfd becomes readable. */
static void v380_loop_drain_signals(v380_loop *l)
{
    for (int i = 0; i < V380_LOOP_MAX_SIGNAL_DRAIN; i++) {
        struct signalfd_siginfo si;
        ssize_t r = read(l->sigfd, &si, sizeof(si));
        if (r != (ssize_t)sizeof(si)) {
            return; /* EAGAIN, partial record, or error: stop draining */
        }
        l->last_signal = (int)si.ssi_signo;
        l->stop = true; /* M0: every tracked signal ends the loop */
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

    if (!v380_loop_block_signals()) {
        free(l);
        return NULL;
    }

    l->epfd = epoll_create1(EPOLL_CLOEXEC);
    if (l->epfd < 0) {
        free(l);
        return NULL;
    }

    sigset_t mask;
    (void)sigemptyset(&mask);
    for (size_t i = 0; i < V380_LOOP_SIGNAL_COUNT; i++) {
        (void)sigaddset(&mask, v380_loop_signals[i]);
    }
    l->sigfd = signalfd(-1, &mask, SFD_CLOEXEC | SFD_NONBLOCK);
    if (l->sigfd < 0) {
        (void)close(l->epfd);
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
        free(l);
        return NULL;
    }
    return l;
}

void v380_loop_free(v380_loop *loop)
{
    if (!V380_ASSERT(loop != NULL)) {
        return;
    }
    /* close() failures on descriptors we own have no recovery path. */
    (void)close(loop->sigfd);
    (void)close(loop->epfd);
    free(loop);
}

int v380_loop_run(v380_loop *loop)
{
    if (!V380_ASSERT(loop != NULL)) {
        return -EINVAL;
    }
    if (loop->stop) {
        /* stop() was requested before this run: consume it and return. */
        loop->stop = false;
        return 0;
    }
    loop->last_signal = 0;

    unsigned eintr_streak = 0;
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
    if (!V380_ASSERT(loop != NULL)) {
        return;
    }
    loop->stop = true;
}

int v380_loop_last_signal(const v380_loop *loop)
{
    if (!V380_ASSERT(loop != NULL)) {
        return 0;
    }
    return loop->last_signal;
}
