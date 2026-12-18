/* SPDX-License-Identifier: GPL-2.0-only */

/* Minimal systemd sd_notify client (systemd.notify(3)): sends READY=1,
 * WATCHDOG=1 and STOPPING=1 datagrams to $NOTIFY_SOCKET without linking
 * libsystemd. The notify socket is a connectionless AF_UNIX datagram target;
 * when NOTIFY_SOCKET is unset or empty every call is a no-op. */

#ifndef V380_NOTIFY_H
#define V380_NOTIFY_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <sys/socket.h>
#include <sys/un.h>

typedef struct {
    int fd; /* notify datagram socket, or -1 when disabled */
    struct sockaddr_un addr;
    socklen_t addrlen;
    uint32_t watchdog_ms; /* half of WATCHDOG_USEC, 0 when disabled */
} v380_notify;

/* Opens the notify socket from the environment. Returns 0 when disabled or
 * ready, or a negative errno when NOTIFY_SOCKET is malformed or the socket
 * cannot be created (state is left disabled). */
[[nodiscard]] int v380_notify_init(v380_notify *n);

/* Sends "READY=1" / "WATCHDOG=1" / "STOPPING=1". Best effort: a missing or
 * stopped systemd manager must never disturb the service. */
void v380_notify_ready(const v380_notify *n);
void v380_notify_watchdog(const v380_notify *n);
void v380_notify_stopping(const v380_notify *n);

/* Closes the notify socket, if any, and resets the state. */
void v380_notify_close(v380_notify *n);

/* Interval at which WATCHDOG=1 should be sent (half WATCHDOG_USEC), or 0
 * when no watchdog was requested. */
[[nodiscard]] uint32_t v380_notify_watchdog_ms(const v380_notify *n);

#endif /* V380_NOTIFY_H */
