/* SPDX-License-Identifier: GPL-2.0-only */

/* systemd sd_notify client (PLAN.md sections 6.3 and 14): one datagram to
 * $NOTIFY_SOCKET, no libsystemd dependency. The socket is nonblocking and
 * every send failure is ignored because notification is best effort. */

#include "v380/notify.h"

#include "v380/assert.h"

#include <errno.h>
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

/* Parses a positive decimal u64 with no sign, spaces or trailing text. */
static bool parse_u64(const char *s, uint64_t *out)
{
    if (!V380_ASSERT(s != NULL) || !V380_ASSERT(out != NULL)) {
        return false;
    }
    if ((s[0] == '\0') || (s[0] < '0') || (s[0] > '9')) {
        return false;
    }
    uint64_t v = 0;
    size_t i = 0;
    for (; (i < 20u) && (s[i] != '\0'); i++) {
        if ((s[i] < '0') || (s[i] > '9')) {
            return false;
        }
        uint64_t digit = (uint64_t)(s[i] - '0');
        if (v > ((UINT64_MAX - digit) / 10u)) {
            return false;
        }
        v = (v * 10u) + digit;
    }
    if (s[i] != '\0') {
        return false; /* more than 20 digits cannot fit in u64 */
    }
    *out = v;
    return true;
}

/* Builds the server address from NOTIFY_SOCKET into n. Supports absolute
 * pathname sockets and Linux abstract sockets written with a leading '@'. */
static int parse_socket_path(v380_notify *n, const char *path)
{
    if (!V380_ASSERT(n != NULL) || !V380_ASSERT(path != NULL)) {
        return -EINVAL;
    }
    size_t len = strlen(path);
    if (len == 0u) {
        return 0; /* disabled */
    }
    (void)memset(&n->addr, 0, sizeof(n->addr));
    n->addr.sun_family = AF_UNIX;
    size_t max = sizeof(n->addr.sun_path);
    if (path[0] == '@') {
        if ((len <= 1u) || (len > max)) {
            return -EINVAL;
        }
        n->addr.sun_path[0] = '\0';
        (void)memcpy(n->addr.sun_path + 1, path + 1, len - 1u);
        n->addrlen = (socklen_t)(offsetof(struct sockaddr_un, sun_path) + len);
        return 0;
    }
    if ((path[0] != '/') || (len >= max)) {
        return -EINVAL;
    }
    (void)memcpy(n->addr.sun_path, path, len + 1u);
    n->addrlen = (socklen_t)(offsetof(struct sockaddr_un, sun_path) + len + 1u);
    return 0;
}

/* Reads WATCHDOG_USEC (and WATCHDOG_PID, when present) and computes the
 * half-interval ping period in milliseconds. */
static uint32_t watchdog_interval_ms(void)
{
    const char *usec = getenv("WATCHDOG_USEC");
    if ((usec == NULL) || (usec[0] == '\0')) {
        return 0u;
    }
    const char *pid_s = getenv("WATCHDOG_PID");
    if ((pid_s != NULL) && (pid_s[0] != '\0')) {
        uint64_t pid = 0;
        if (!parse_u64(pid_s, &pid) || (pid != (uint64_t)getpid())) {
            return 0u;
        }
    }
    uint64_t value = 0;
    if (!parse_u64(usec, &value) || (value == 0u)) {
        return 0u;
    }
    uint64_t half_ms = value / 2000u;
    if (value / 2000u == 0u && value > 0u) {
        half_ms = 1u;
    }
    if (half_ms > (uint64_t)UINT32_MAX) {
        half_ms = (uint64_t)UINT32_MAX;
    }
    return (uint32_t)half_ms;
}

int v380_notify_init(v380_notify *n)
{
    if (!V380_ASSERT(n != NULL)) {
        return -EINVAL;
    }
    n->fd = -1;
    n->addrlen = 0;
    n->watchdog_ms = 0;
    const char *path = getenv("NOTIFY_SOCKET");
    if ((path == NULL) || (path[0] == '\0')) {
        return 0;
    }
    int rc = parse_socket_path(n, path);
    if (rc != 0) {
        return rc;
    }
    n->fd = socket(AF_UNIX, SOCK_DGRAM | SOCK_CLOEXEC | SOCK_NONBLOCK, 0);
    if (n->fd < 0) {
        int err = errno;
        n->addrlen = 0;
        return -err;
    }
    n->watchdog_ms = watchdog_interval_ms();
    return 0;
}

/* Sends one preformatted state datagram; best effort. */
static void send_state(const v380_notify *n, const char *msg)
{
    if (!V380_ASSERT(n != NULL) || !V380_ASSERT(msg != NULL)) {
        return;
    }
    if (n->fd < 0) {
        return;
    }
    size_t len = strlen(msg);
    ssize_t r = sendto(n->fd, msg, len, MSG_NOSIGNAL,
                       (const struct sockaddr *)&n->addr, n->addrlen);
    if (r == (ssize_t)len) {
        return;
    }
    /* Best-effort notification: nothing to recover, errors may be ENOTCONN
     * before the manager binds the socket at early boot. */
}

void v380_notify_ready(const v380_notify *n)
{
    if (!V380_ASSERT(n != NULL)) {
        return;
    }
    send_state(n, "READY=1");
}

void v380_notify_watchdog(const v380_notify *n)
{
    if (!V380_ASSERT(n != NULL)) {
        return;
    }
    send_state(n, "WATCHDOG=1");
}

void v380_notify_stopping(const v380_notify *n)
{
    if (!V380_ASSERT(n != NULL)) {
        return;
    }
    send_state(n, "STOPPING=1");
}

void v380_notify_close(v380_notify *n)
{
    if (!V380_ASSERT(n != NULL)) {
        return;
    }
    if (n->fd >= 0) {
        (void)close(n->fd);
        n->fd = -1;
    }
    n->addrlen = 0;
    n->watchdog_ms = 0;
}

uint32_t v380_notify_watchdog_ms(const v380_notify *n)
{
    if (!V380_ASSERT(n != NULL)) {
        return 0u;
    }
    return (n->fd >= 0) ? n->watchdog_ms : 0u;
}
