/* SPDX-License-Identifier: GPL-2.0-only */

/* Event loop implementation (PLAN.md sections 5.2, 7, 16.1): level-level
 * epoll, signalfd shutdown, fixed-capacity watcher table, iterative timer
 * min-heap with generation handles. All storage lives in the single
 * startup-time allocation (rule 3); every drain loop carries an explicit
 * cap (rule 2); dispatch uses no function pointers (rule 9). */

#include "v380/loop.h"

#include "v380/assert.h"

#include <errno.h>
#include <limits.h>
#include <signal.h>
#include <stdlib.h>
#include <string.h>
#include <sys/epoll.h>
#include <sys/signalfd.h>
#include <time.h>
#include <unistd.h>

#define V380_LOOP_MAX_EVENTS 64
#define V380_LOOP_MAX_SIGNAL_DRAIN 16
#define V380_LOOP_MAX_EINTR 1024

typedef struct {
    int fd;
    uint8_t kind;
    uint32_t id;
    uint32_t gen;
    bool active;
} watcher_rec;

typedef struct {
    int64_t deadline_ms;
    uint32_t period_ms;
    uint8_t kind;
    uint32_t id;
    uint32_t gen;
    bool active;
} timer_rec;

typedef struct {
    int64_t deadline_ms;
    uint16_t idx;
} heap_ent;

struct v380_loop {
    int epfd;
    int sigfd;
    bool stop;
    int stop_rc;
    int last_signal;
    sigset_t saved_mask;
    bool mask_saved;
    watcher_rec watchers[V380_LOOP_MAX_WATCHERS];
    timer_rec timers[V380_LOOP_MAX_TIMERS];
    heap_ent heap[V380_LOOP_MAX_TIMERS];
    size_t heap_n;
};

static const int v380_loop_signals[] = { SIGTERM, SIGINT, SIGHUP };
#define V380_LOOP_SIGNAL_COUNT \
    (sizeof(v380_loop_signals) / sizeof(v380_loop_signals[0]))

static int64_t v380_loop_now_ms(void)
{
    struct timespec ts;
    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0) {
        return 0; /* monotonic clock cannot realistically fail once booted */
    }
    return ((int64_t)ts.tv_sec * 1000) + (ts.tv_nsec / 1000000);
}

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
 * the signalfd becomes readable. The loop stops on every tracked signal:
 * SIGHUP returns to main for an in-process reload, termination signals end
 * the service. A termination signal in the same burst wins over SIGHUP, so
 * shutdown is never mistaken for a reload; the first termination signal is
 * kept as the reason. */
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
        int signo = (int)si.ssi_signo;
        if (signo == SIGHUP) {
            if (!l->stop) {
                l->last_signal = SIGHUP;
                l->stop = true;
            }
        } else {
            if (!l->stop || (l->last_signal == SIGHUP)) {
                l->last_signal = signo;
            }
            l->stop = true;
        }
    }
}

/* --- watcher table ------------------------------------------------------ */

/* Watcher cookie = (gen << 32) | (slot + 1); slot + 1 is never 0, and the
 * signalfd uses the reserved cookie 0. */
static uint64_t encode_watch(uint32_t gen, size_t slot)
{
    if (!V380_ASSERT(slot < V380_LOOP_MAX_WATCHERS)) {
        return 0;
    }
    return ((uint64_t)gen << 32u) | (uint64_t)(slot + 1u);
}

static bool decode_watch(uint64_t data, uint32_t *gen, size_t *slot)
{
    if (!V380_ASSERT(gen != NULL) || !V380_ASSERT(slot != NULL)) {
        return false;
    }
    if (data == 0) {
        return false; /* reserved signalfd cookie */
    }
    uint64_t idx = (data & 0xffffffffu) - 1u;
    if (idx >= (uint64_t)V380_LOOP_MAX_WATCHERS) {
        return false;
    }
    *gen = (uint32_t)(data >> 32u);
    *slot = (size_t)idx;
    return true;
}

static uint32_t interest_to_epoll(uint32_t events)
{
    uint32_t out = 0;
    if ((events & V380_LO_IN) != 0) {
        out |= (uint32_t)EPOLLIN | (uint32_t)EPOLLRDHUP;
    }
    if ((events & V380_LO_OUT) != 0) {
        out |= (uint32_t)EPOLLOUT;
    }
    return out;
}

static uint32_t epoll_to_interest(uint32_t events)
{
    uint32_t out = 0;
    if ((events & (uint32_t)EPOLLIN) != 0) {
        out |= V380_LO_IN;
    }
    if ((events & (uint32_t)EPOLLOUT) != 0) {
        out |= V380_LO_OUT;
    }
    /* EPOLLRDHUP means the peer closed its write side while data may still
     * be readable: it surfaces as readability so the read path drains the
     * remainder and then observes the EOF. Only EPOLLERR/EPOLLHUP are hard
     * errors. */
    if ((events & ((uint32_t)EPOLLIN | (uint32_t)EPOLLRDHUP)) != 0) {
        out |= V380_LO_IN;
    }
    if ((events & ((uint32_t)EPOLLERR | (uint32_t)EPOLLHUP)) != 0) {
        out |= V380_LO_ERROR;
    }
    return out;
}

int v380_loop_watch(v380_loop *loop, int fd, v380_loop_kind kind, uint32_t id,
                    uint32_t events)
{
    if (!V380_ASSERT(loop != NULL) || !V380_ASSERT(loop->epfd >= 0) ||
        !V380_ASSERT(fd >= 0)) {
        return -EINVAL;
    }
    size_t slot = V380_LOOP_MAX_WATCHERS;
    for (size_t i = 0; i < V380_LOOP_MAX_WATCHERS; i++) {
        if (!loop->watchers[i].active) {
            slot = i;
            break;
        }
    }
    if (slot == V380_LOOP_MAX_WATCHERS) {
        return -ENOSPC;
    }
    watcher_rec *w = &loop->watchers[slot];
    struct epoll_event ev;
    (void)memset(&ev, 0, sizeof(ev));
    ev.events = interest_to_epoll(events);
    ev.data.u64 = encode_watch(w->gen, slot);
    if (epoll_ctl(loop->epfd, EPOLL_CTL_ADD, fd, &ev) != 0) {
        return -errno;
    }
    w->fd = fd;
    w->kind = (uint8_t)kind;
    w->id = id;
    w->active = true;
    return (int)slot;
}

int v380_loop_watch_set(v380_loop *loop, int slot, uint32_t events)
{
    if (!V380_ASSERT(loop != NULL) || !V380_ASSERT(loop->epfd >= 0)) {
        return -EINVAL;
    }
    if (!V380_ASSERT((slot >= 0) && ((size_t)slot < V380_LOOP_MAX_WATCHERS))) {
        return -EINVAL;
    }
    watcher_rec *w = &loop->watchers[slot];
    if (!V380_ASSERT(w->active)) {
        return -EINVAL;
    }
    struct epoll_event ev;
    (void)memset(&ev, 0, sizeof(ev));
    ev.events = interest_to_epoll(events);
    ev.data.u64 = encode_watch(w->gen, (size_t)slot);
    if (epoll_ctl(loop->epfd, EPOLL_CTL_MOD, w->fd, &ev) != 0) {
        return -errno;
    }
    return 0;
}

void v380_loop_unwatch(v380_loop *loop, int slot)
{
    if (!V380_ASSERT(loop != NULL) || !V380_ASSERT(loop->epfd >= 0)) {
        return;
    }
    if (!V380_ASSERT((slot >= 0) && ((size_t)slot < V380_LOOP_MAX_WATCHERS))) {
        return;
    }
    watcher_rec *w = &loop->watchers[slot];
    if (!w->active) {
        return;
    }
    /* DEL before the owner closes the fd; a failure here still invalidates
     * the slot, and the gen check discards any late event. */
    struct epoll_event ev;
    (void)memset(&ev, 0, sizeof(ev));
    (void)epoll_ctl(loop->epfd, EPOLL_CTL_DEL, w->fd, &ev);
    w->active = false;
    w->gen++;
}

/* --- timer min-heap (iterative; rule 1) --------------------------------- */

/* Hole-based sift-up: the moved entry travels in ent, so the loop only
 * reads parent slots; the caller passes pos = heap_n (0..MAX-1 guaranteed
 * by the caller's capacity guard). */
static void heap_sift_up(v380_loop *l, size_t pos, heap_ent ent)
{
    while (pos > 0) {
        size_t parent = (pos - 1) / 2;
        if (l->heap[parent].deadline_ms <= ent.deadline_ms) {
            break;
        }
        l->heap[pos] = l->heap[parent];
        pos = parent;
    }
    l->heap[pos] = ent;
}

static void heap_sift_down(v380_loop *l, size_t pos)
{
    if (!V380_ASSERT(pos < V380_LOOP_MAX_TIMERS)) {
        return;
    }
    /* Each step moves pos to a child index below heap_n, so a heap of at
     * most V380_LOOP_MAX_TIMERS entries always settles before the cap
     * (rule 2). */
    for (size_t steps = 0; steps < V380_LOOP_MAX_TIMERS; steps++) {
        size_t left = (2 * pos) + 1;
        size_t right = left + 1;
        size_t small = pos;
        if ((left < l->heap_n) &&
            (l->heap[left].deadline_ms < l->heap[small].deadline_ms)) {
            small = left;
        }
        if ((right < l->heap_n) &&
            (l->heap[right].deadline_ms < l->heap[small].deadline_ms)) {
            small = right;
        }
        if (small == pos) {
            break;
        }
        heap_ent tmp = l->heap[small];
        l->heap[small] = l->heap[pos];
        l->heap[pos] = tmp;
        pos = small;
    }
}

static int heap_push(v380_loop *l, int64_t deadline, uint16_t idx)
{
    if (l->heap_n >= V380_LOOP_MAX_TIMERS) {
        return -ENOSPC;
    }
    heap_ent ent = { .deadline_ms = deadline, .idx = idx };
    heap_sift_up(l, l->heap_n, ent);
    l->heap_n++;
    return 0;
}

static void heap_pop(v380_loop *l)
{
    if (!V380_ASSERT(l->heap_n > 0)) {
        return;
    }
    l->heap_n--;
    if (l->heap_n > 0) {
        l->heap[0] = l->heap[l->heap_n];
        heap_sift_down(l, 0);
    }
}

/* Removes the entry referencing timer slot idx (an active timer owns
 * exactly one entry). Keeps the heap invariant so the number of outstanding
 * heap entries always equals the number of active timers. The replacement
 * travels hole-based: the hole at k first sinks past smaller children, then
 * the moved entry rises past greater parents. */
static void heap_remove_idx(v380_loop *l, uint16_t idx)
{
    for (size_t k = 0; k < l->heap_n; k++) {
        if (l->heap[k].idx == idx) {
            l->heap_n--;
            if (k < l->heap_n) {
                heap_ent moved = l->heap[l->heap_n];
                size_t pos = k;
                /* The same explicit bound as heap_sift_down (rule 2). */
                for (size_t steps = 0; steps < V380_LOOP_MAX_TIMERS; steps++) {
                    size_t left = (2 * pos) + 1;
                    size_t right = left + 1;
                    size_t small = pos;
                    if ((left < l->heap_n) &&
                        (l->heap[left].deadline_ms < moved.deadline_ms)) {
                        small = left;
                    }
                    if ((right < l->heap_n) &&
                        (l->heap[right].deadline_ms < moved.deadline_ms)) {
                        small = right;
                    }
                    if (small == pos) {
                        break;
                    }
                    l->heap[pos] = l->heap[small];
                    pos = small;
                }
                heap_sift_up(l, pos, moved);
            }
            return;
        }
    }
}

/* Timer handle layout: 8-bit slot (V380_LOOP_MAX_TIMERS <= 256) and 23-bit
 * generation. The generation wraps after ~8.3 million cancels per slot; a
 * wrapped stale handle can then be ignored silently, which is the documented
 * worst case. The shifted generation stays below INT_MAX (0x7fffff << 8). */
#define V380_TIMER_SLOT_BITS 8u
#define V380_TIMER_SLOT_MASK 0xffu
#define V380_TIMER_GEN_MAX 0x7fffffu

int v380_loop_timer(v380_loop *loop, uint32_t delay_ms, v380_loop_kind kind,
                    uint32_t id, uint32_t period_ms)
{
    if (!V380_ASSERT(loop != NULL)) {
        return -EINVAL;
    }
    size_t slot = V380_LOOP_MAX_TIMERS;
    for (size_t i = 0; i < V380_LOOP_MAX_TIMERS; i++) {
        if (!loop->timers[i].active) {
            slot = i;
            break;
        }
    }
    if (slot == V380_LOOP_MAX_TIMERS) {
        return -ENOSPC;
    }
    if (!V380_ASSERT(slot <= V380_TIMER_SLOT_MASK)) {
        return -EINVAL;
    }
    timer_rec *t = &loop->timers[slot];
    int64_t deadline = v380_loop_now_ms() + (int64_t)delay_ms;
    int rc = heap_push(loop, deadline, (uint16_t)slot);
    if (rc != 0) {
        return rc;
    }
    t->deadline_ms = deadline;
    t->period_ms = period_ms;
    t->kind = (uint8_t)kind;
    t->id = id;
    t->active = true;
    return (int)((t->gen << V380_TIMER_SLOT_BITS) | (uint32_t)slot);
}

void v380_loop_timer_cancel(v380_loop *loop, int handle)
{
    if (!V380_ASSERT(loop != NULL)) {
        return;
    }
    if (handle < 0) {
        return;
    }
    uint32_t gen = (uint32_t)handle >> V380_TIMER_SLOT_BITS;
    size_t slot = (size_t)((uint32_t)handle & V380_TIMER_SLOT_MASK);
    if (slot >= V380_LOOP_MAX_TIMERS) {
        return;
    }
    timer_rec *t = &loop->timers[slot];
    if (!t->active || (t->gen != gen)) {
        return; /* stale or already-fired handle: nothing to do */
    }
    t->active = false;
    t->gen = (t->gen + 1u) & V380_TIMER_GEN_MAX;
    heap_remove_idx(loop, (uint16_t)slot);
}

/* Pops every expired timer (bounded by V380_LOOP_MAX_TIMERS_PER_WAKE, rule
 * 2) and dispatches it. */
static void v380_loop_dispatch_timers(v380_loop *l)
{
    if (!V380_ASSERT(l != NULL)) {
        return;
    }
    int64_t now = v380_loop_now_ms();
    unsigned dispatched = 0;
    while ((l->heap_n > 0) && (dispatched < V380_LOOP_MAX_TIMERS_PER_WAKE)) {
        heap_ent top = l->heap[0];
        if (top.deadline_ms > now) {
            break;
        }
        heap_pop(l);
        if (!V380_ASSERT(top.idx < V380_LOOP_MAX_TIMERS)) {
            continue;
        }
        timer_rec *t = &l->timers[top.idx];
        if (!t->active) {
            continue; /* defensive: cancelled entries are removed eagerly */
        }
        v380_loop_kind kind = (v380_loop_kind)t->kind;
        uint32_t id = t->id;
        if (t->period_ms > 0) {
            int64_t next = now + (int64_t)t->period_ms;
            if (heap_push(l, next, top.idx) != 0) {
                t->active = false; /* heap full: drop the timer (bounded) */
                continue;
            }
            t->deadline_ms = next;
        } else {
            t->active = false;
            t->gen = (t->gen + 1u) & V380_TIMER_GEN_MAX;
        }
        v380_service_dispatch(kind, id, 0);
        dispatched++;
    }
}

/* epoll_wait timeout in ms until the next timer deadline; -1 when no timer
 * is armed. */
static int v380_loop_wait_timeout(const v380_loop *l)
{
    if (l->heap_n == 0) {
        return -1;
    }
    int64_t now = v380_loop_now_ms();
    int64_t next = l->heap[0].deadline_ms;
    if (next <= now) {
        return 0;
    }
    int64_t delta = next - now;
    const int64_t max_wait_ms = 600000;
    if (delta > max_wait_ms) {
        return 600000; /* clamp far deadlines; timers re-check */
    }
    return (delta > (int64_t)INT_MAX) ? INT_MAX : (int)delta;
}

/* Routes one epoll event batch through the single static dispatch call.
 * Events for closed/reused slots are discarded via the generation check. */
static void v380_loop_dispatch_events(v380_loop *l, const struct epoll_event *evs,
                                      int n)
{
    if (!V380_ASSERT(l != NULL) || !V380_ASSERT(evs != NULL)) {
        return;
    }
    for (int i = 0; i < n; i++) {
        uint64_t raw = evs[i].data.u64;
        if (raw == 0) {
            v380_loop_drain_signals(l);
            continue;
        }
        uint32_t gen = 0;
        size_t slot = 0;
        if (!decode_watch(raw, &gen, &slot)) {
            continue;
        }
        const watcher_rec *w = &l->watchers[slot];
        if (!w->active || (w->gen != gen)) {
            continue; /* stale event for a closed or reused slot */
        }
        v380_service_dispatch((v380_loop_kind)w->kind, w->id,
                              epoll_to_interest(evs[i].events));
    }
}

/* Broken camera/client sockets must surface as write errors (EPIPE) instead
 * of killing the process through SIGPIPE's default action. The process is
 * single-threaded, so a process-wide ignore is sufficient. */
static bool v380_loop_ignore_sigpipe(void)
{
    struct sigaction sa;
    (void)memset(&sa, 0, sizeof(sa));
    sa.sa_handler = SIG_IGN;
    sa.sa_flags = 0;
    if (sigemptyset(&sa.sa_mask) != 0) {
        return false;
    }
    return sigaction(SIGPIPE, &sa, NULL) == 0;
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

    if (!v380_loop_ignore_sigpipe()) {
        free(l);
        return NULL;
    }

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

    /* Signalfd watcher encoding: the reserved cookie 0. */
    struct epoll_event ev;
    (void)memset(&ev, 0, sizeof(ev));
    ev.events = EPOLLIN;
    ev.data.u64 = 0u;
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
        /* A stop()/abort() was requested before this run: consume it. */
        loop->stop = false;
        int rc = loop->stop_rc;
        loop->stop_rc = 0;
        return rc;
    }
    loop->last_signal = 0;

    unsigned eintr_streak = 0;
    /* Event-loop exception to rule 2: this loop is intentionally
     * non-terminating until a tracked signal arrives. The per-iteration work
     * is statically bounded. */
    while (!loop->stop) {
        struct epoll_event evs[V380_LOOP_MAX_EVENTS];
        int timeout = v380_loop_wait_timeout(loop);
        int n = epoll_wait(loop->epfd, evs, V380_LOOP_MAX_EVENTS, timeout);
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
        v380_loop_dispatch_events(loop, evs, n);
        v380_loop_dispatch_timers(loop);
    }
    loop->stop = false; /* consumed; a later run waits for a fresh signal */
    int rc = loop->stop_rc;
    loop->stop_rc = 0;
    return rc;
}

void v380_loop_stop(v380_loop *loop)
{
    if (!V380_ASSERT(loop != NULL) || !V380_ASSERT(loop->epfd >= 0)) {
        return;
    }
    loop->stop = true;
    loop->stop_rc = 0;
}

void v380_loop_abort(v380_loop *loop, int rc)
{
    if (!V380_ASSERT(loop != NULL) || !V380_ASSERT(loop->epfd >= 0)) {
        return;
    }
    if (!V380_ASSERT(rc != 0)) {
        return;
    }
    loop->stop = true;
    loop->stop_rc = rc;
}

int v380_loop_last_signal(const v380_loop *loop)
{
    if (!V380_ASSERT(loop != NULL) || !V380_ASSERT(loop->sigfd >= 0)) {
        return 0;
    }
    return loop->last_signal;
}
