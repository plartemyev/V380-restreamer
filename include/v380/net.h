/* SPDX-License-Identifier: GPL-2.0-only */

/* Nonblocking TCP helpers for camera connections (PLAN.md sections 5.2, 7):
 * IPv4 literal connects, incremental exact read/write with WOULD_BLOCK
 * returns (no blocking, no MSG_WAITALL), TCP_NODELAY. The caller integrates
 * with the epoll loop; timeouts are enforced by loop timers, not here. */

#ifndef V380_NET_H
#define V380_NET_H

#include <netinet/in.h>
#include <stddef.h>
#include <stdint.h>
#include <sys/socket.h>

/* Largest formatted IPv4/IPv6 literal including the NUL. */
#define V380_IP_STR_MAX INET6_ADDRSTRLEN

/* A parsed IPv4 or IPv6 address in network byte order. IPv4-mapped IPv6
 * addresses from accepted sockets are normalized to AF_INET so peer
 * comparison, URL formatting and SDP c= lines agree across dual-stack
 * listeners. family is AF_INET or AF_INET6 (0 when unset). */
typedef struct {
    uint8_t family;
    uint8_t bytes[16];
} v380_ip_addr;

/* Stores an IPv4 address given in network byte order in out. */
void v380_net_ipv4(uint32_t net, v380_ip_addr *out);

/* Parses an IPv4 or IPv6 literal (no brackets, no zone id). Returns false
 * on invalid input. */
[[nodiscard]] bool v380_net_ip_parse(const char *s, size_t n,
                                     v380_ip_addr *out);

/* Formats the literal without brackets; false when out is too small. */
[[nodiscard]] bool v380_net_ip_format(const v380_ip_addr *ip, char *out,
                                      size_t cap);

/* Compares two normalized addresses (family and bytes). */
[[nodiscard]] bool v380_net_ip_equal(const v380_ip_addr *a,
                                     const v380_ip_addr *b);

/* True for 127.0.0.0/8 and ::1. */
[[nodiscard]] bool v380_net_ip_is_loopback(const v380_ip_addr *ip);

/* True for 0.0.0.0 and ::. */
[[nodiscard]] bool v380_net_ip_is_any(const v380_ip_addr *ip);

/* Fills out with the socket address for ip:port and returns its length, or
 * 0 for an invalid address. */
[[nodiscard]] socklen_t v380_net_to_sockaddr(const v380_ip_addr *ip,
                                             uint16_t port,
                                             struct sockaddr_storage *out);

/* Normalizes an accepted or received socket address into out. */
[[nodiscard]] bool v380_net_from_sockaddr(const struct sockaddr *sa,
                                          socklen_t len, v380_ip_addr *out);

/* Length of a sockaddr_storage-backed address (0 for unknown families). */
[[nodiscard]] socklen_t v380_net_sockaddr_len(const struct sockaddr *sa);

/* Port of a sockaddr_storage-backed address, in host byte order. */
[[nodiscard]] uint16_t v380_net_sockaddr_port(const struct sockaddr *sa);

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
