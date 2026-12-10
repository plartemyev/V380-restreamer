/* SPDX-License-Identifier: GPL-2.0-only */

#include "test_util.h"
#include "v380/loop.h"

#include <signal.h>

static int fresh_loop_state(void)
{
    v380_loop *l = v380_loop_new();
    CHECK(l != NULL);
    CHECK(v380_loop_last_signal(l) == 0);
    v380_loop_free(l);
    return 0;
}

static int signal_stop(void)
{
    v380_loop *l = v380_loop_new();
    CHECK(l != NULL);
    CHECK(raise(SIGTERM) == 0);
    CHECK(v380_loop_run(l) == 0);
    CHECK(v380_loop_last_signal(l) == SIGTERM);
    v380_loop_free(l);
    return 0;
}

static int sigint_and_sighup(void)
{
    v380_loop *l = v380_loop_new();
    CHECK(l != NULL);
    CHECK(raise(SIGINT) == 0);
    CHECK(v380_loop_run(l) == 0);
    CHECK(v380_loop_last_signal(l) == SIGINT);
    CHECK(raise(SIGHUP) == 0);
    CHECK(v380_loop_run(l) == 0);
    CHECK(v380_loop_last_signal(l) == SIGHUP);
    v380_loop_free(l);
    return 0;
}

static int stop_before_run(void)
{
    v380_loop *l = v380_loop_new();
    CHECK(l != NULL);
    v380_loop_stop(l);
    CHECK(v380_loop_run(l) == 0); /* returns without waiting */
    CHECK(v380_loop_last_signal(l) == 0);
    v380_loop_free(l);
    return 0;
}

int main(void)
{
    RUN(fresh_loop_state);
    RUN(signal_stop);
    RUN(sigint_and_sighup);
    RUN(stop_before_run);
    return test_report();
}
