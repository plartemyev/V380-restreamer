/* SPDX-License-Identifier: GPL-2.0-only */

/* Nonblocking TCP helpers for camera connections (PLAN.md sections 5.2, 7):
 * IPv4 literal connects, incremental exact read/write with WOULD_BLOCK
 * returns (no blocking, no MSG_WAITALL), TCP_NODELAY. The caller integrates
 * with the epoll loop; timeouts are enforced by loop timers, not here. */

#ifndef V380_NET_H
#define V380_NET_H

#include <stddef.h>
#include <stdint.h>

typedef enum {
    V380_NET_OK = 0,
    V380_NET_WOULD_BLOCK,
    V380_NET_EOF,
    V380_NET_ERROR
} v380_net_err;

/* Creates a nonblocking CLOEXEC IPv4 socket with TCP_NODELAY and starts the
 * connect to ip:port. ip_net is in network byte order. Returns OK when the
 * connection is established or in progress (wait for writability); *fd is
 * always set on OK. */
[[nodiscard]] v380_net_err v380_net_connect_start(uint32_t ip_net,
                                                  uint16_t port, int *fd);

/* Checks SO_ERROR after the socket became writable. */
[[nodiscard]] v380_net_err v380_net_connect_finish(int fd);

/* Writes up to *len bytes from buf; *len is decremented by the amount
 * written. Returns OK only when *len reached 0, WOULD_BLOCK when part or
 * nothing was written, ERROR on failure. */
[[nodiscard]] v380_net_err v380_net_write(int fd, const uint8_t *buf,
                                          size_t *len);

/* Appends bytes to buf at *len up to cap; *len grows by the amount read.
 * Returns OK on progress, WOULD_BLOCK when the socket is drained, EOF on
 * orderly shutdown, ERROR on failure. */
[[nodiscard]] v380_net_err v380_net_read(int fd, uint8_t *buf, size_t cap,
                                         size_t *len);

/* close() exactly once: on Linux the descriptor is closed even when close
 * reports EINTR, so no retry is attempted; other failures are reported so no
 * return value is silently discarded (rule 7). */
[[nodiscard]] v380_net_err v380_net_close(int fd);

#endif /* V380_NET_H */
