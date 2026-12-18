/* SPDX-License-Identifier: GPL-2.0-only */

/* sd_notify protocol unit tests: disabled state, abstract and pathname
 * NOTIFY_SOCKET datagrams, READY/WATCHDOG/STOPPING messages, watchdog
 * interval parsing and WATCHDOG_PID filtering. */

#include "test_util.h"
#include "v380/notify.h"

#include <arpa/inet.h>
#include <errno.h>
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <unistd.h>

#define TEST_SOCK_NAME "v380-notify-test"
#define TEST_SOCK_PATH "./v380-notify-test.sock"

static void clear_env(void)
{
    (void)unsetenv("NOTIFY_SOCKET");
    (void)unsetenv("WATCHDOG_USEC");
    (void)unsetenv("WATCHDOG_PID");
}

static int bind_abstract(int *fd, char *env_path, size_t env_cap)
{
    int s = socket(AF_UNIX, SOCK_DGRAM | SOCK_CLOEXEC, 0);
    CHECK(s >= 0);
    char name[64];
    int n = snprintf(name, sizeof(name), TEST_SOCK_NAME "-%ld", (long)getpid());
    CHECK((n > 0) && ((size_t)n < sizeof(name)));
    struct sockaddr_un sa;
    (void)memset(&sa, 0, sizeof(sa));
    sa.sun_family = AF_UNIX;
    sa.sun_path[0] = '\0';
    (void)memcpy(sa.sun_path + 1, name, (size_t)n);
    socklen_t len =
        (socklen_t)(offsetof(struct sockaddr_un, sun_path) + 1u + (size_t)n);
    CHECK(bind(s, (const struct sockaddr *)&sa, len) == 0);
    int sn = snprintf(env_path, env_cap, "@%s", name);
    CHECK((sn > 0) && ((size_t)sn < env_cap));
    *fd = s;
    return 0;
}

static ssize_t recv_msg(int fd, char *buf, size_t cap)
{
    struct sockaddr_un from;
    socklen_t flen = sizeof(from);
    return recvfrom(fd, buf, cap - 1u, MSG_DONTWAIT, (struct sockaddr *)&from,
                    &flen);
}

static int disabled_without_env(void)
{
    clear_env();
    v380_notify n;
    CHECK(v380_notify_init(&n) == 0);
    CHECK(n.fd < 0);
    CHECK(v380_notify_watchdog_ms(&n) == 0u);
    v380_notify_ready(&n);
    v380_notify_watchdog(&n);
    v380_notify_stopping(&n);
    v380_notify_close(&n);
    return 0;
}

static int sends_abstract_datagrams(void)
{
    clear_env();
    int srv = -1;
    char env[128];
    CHECK(bind_abstract(&srv, env, sizeof(env)) == 0);
    CHECK(setenv("NOTIFY_SOCKET", env, 1) == 0);
    CHECK(setenv("WATCHDOG_USEC", "1000000", 1) == 0);
    char pidbuf[32];
    (void)snprintf(pidbuf, sizeof(pidbuf), "%ld", (long)getpid());
    CHECK(setenv("WATCHDOG_PID", pidbuf, 1) == 0);

    v380_notify n;
    CHECK(v380_notify_init(&n) == 0);
    CHECK(n.fd >= 0);
    CHECK(v380_notify_watchdog_ms(&n) == 500u);

    char buf[128];
    v380_notify_ready(&n);
    ssize_t r = recv_msg(srv, buf, sizeof(buf));
    CHECK(r == (ssize_t)strlen("READY=1"));
    buf[r] = '\0';
    CHECK(strcmp(buf, "READY=1") == 0);

    v380_notify_watchdog(&n);
    r = recv_msg(srv, buf, sizeof(buf));
    CHECK(r == (ssize_t)strlen("WATCHDOG=1"));
    buf[r] = '\0';
    CHECK(strcmp(buf, "WATCHDOG=1") == 0);

    v380_notify_stopping(&n);
    r = recv_msg(srv, buf, sizeof(buf));
    CHECK(r == (ssize_t)strlen("STOPPING=1"));
    buf[r] = '\0';
    CHECK(strcmp(buf, "STOPPING=1") == 0);

    v380_notify_close(&n);
    CHECK(n.fd < 0);
    CHECK(close(srv) == 0);
    clear_env();
    return 0;
}

static int watchdog_pid_filter(void)
{
    clear_env();
    int srv = -1;
    char env[128];
    CHECK(bind_abstract(&srv, env, sizeof(env)) == 0);
    CHECK(setenv("NOTIFY_SOCKET", env, 1) == 0);
    CHECK(setenv("WATCHDOG_USEC", "2000000", 1) == 0);
    CHECK(setenv("WATCHDOG_PID", "999999", 1) == 0);
    v380_notify n;
    CHECK(v380_notify_init(&n) == 0);
    CHECK(n.fd >= 0);
    CHECK(v380_notify_watchdog_ms(&n) == 0u);
    v380_notify_close(&n);
    CHECK(close(srv) == 0);
    clear_env();
    return 0;
}

static int pathname_socket_and_invalid(void)
{
    clear_env();
    char cwd[512];
    CHECK(getcwd(cwd, sizeof(cwd)) != NULL);
    char path[640];
    int pn = snprintf(path, sizeof(path), "%s/%s", cwd, TEST_SOCK_PATH);
    CHECK((pn > 0) && ((size_t)pn < sizeof(path)));
    (void)unlink(path);
    int srv = socket(AF_UNIX, SOCK_DGRAM | SOCK_CLOEXEC, 0);
    CHECK(srv >= 0);
    struct sockaddr_un sa;
    (void)memset(&sa, 0, sizeof(sa));
    sa.sun_family = AF_UNIX;
    CHECK((size_t)pn < sizeof(sa.sun_path));
    (void)memcpy(sa.sun_path, path, (size_t)pn + 1u);
    socklen_t len =
        (socklen_t)(offsetof(struct sockaddr_un, sun_path) + (size_t)pn + 1u);
    CHECK(bind(srv, (const struct sockaddr *)&sa, len) == 0);
    CHECK(setenv("NOTIFY_SOCKET", path, 1) == 0);
    v380_notify n;
    CHECK(v380_notify_init(&n) == 0);
    CHECK(n.fd >= 0);
    char buf[32];
    v380_notify_ready(&n);
    ssize_t r = recv_msg(srv, buf, sizeof(buf));
    CHECK(r == (ssize_t)strlen("READY=1"));
    v380_notify_close(&n);
    CHECK(close(srv) == 0);
    (void)unlink(path);

    /* Relative, empty-abstract and overlong paths are rejected. */
    CHECK(setenv("NOTIFY_SOCKET", "relative.sock", 1) == 0);
    CHECK(v380_notify_init(&n) < 0);
    CHECK(n.fd < 0);
    CHECK(setenv("NOTIFY_SOCKET", "@", 1) == 0);
    CHECK(v380_notify_init(&n) < 0);
    char big[200];
    (void)memset(big, 'a', sizeof(big));
    big[0] = '/';
    big[sizeof(big) - 1u] = '\0';
    CHECK(setenv("NOTIFY_SOCKET", big, 1) == 0);
    CHECK(v380_notify_init(&n) < 0);
    clear_env();
    return 0;
}

int main(void)
{
    RUN(disabled_without_env);
    RUN(sends_abstract_datagrams);
    RUN(watchdog_pid_filter);
    RUN(pathname_socket_and_invalid);
    return test_report();
}
