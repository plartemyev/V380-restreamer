/* SPDX-License-Identifier: GPL-2.0-only */

/* Nonblocking TCP helpers (PLAN.md sections 5.2, 7). All sockets are
 * SOCK_NONBLOCK | SOCK_CLOEXEC; every helper validates parameters and
 * returns an explicit status (rules 5, 7, 9). */

#include "v380/net.h"
#include "v380/assert.h"

#include <arpa/inet.h>
#include <errno.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

static bool is_retry_errno(int err)
{
    return (err == EAGAIN) || (err == EWOULDBLOCK) || (err == EINTR);
}

v380_net_err v380_net_connect_start(uint32_t ip_net, uint16_t port, int *fd)
{
    if (!V380_ASSERT(fd != NULL) || !V380_ASSERT(port != 0)) {
        return V380_NET_ERROR;
    }
    int s = socket(AF_INET, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
    if (s < 0) {
        return V380_NET_ERROR;
    }
    /* Latency over throughput for command/media exchanges; a failure is
     * non-fatal and cannot be meaningfully recovered (rule 7). */
    const int one = 1;
    (void)setsockopt(s, IPPROTO_TCP, TCP_NODELAY, &one, sizeof(one));

    struct sockaddr_in sa;
    (void)memset(&sa, 0, sizeof(sa));
    sa.sin_family = AF_INET;
    sa.sin_port = htons(port);
    sa.sin_addr.s_addr = ip_net;
    if (connect(s, (const struct sockaddr *)&sa, sizeof(sa)) == 0) {
        *fd = s; /* loopback connects can complete immediately */
        return V380_NET_OK;
    }
    if (errno == EINPROGRESS) {
        *fd = s;
        return V380_NET_OK;
    }
    int err = errno;
    (void)close(s);
    errno = err; /* keep the caller's errno meaningful */
    return V380_NET_ERROR;
}

v380_net_err v380_net_connect_finish(int fd)
{
    if (!V380_ASSERT(fd >= 0)) {
        return V380_NET_ERROR;
    }
    int err = 0;
    socklen_t len = sizeof(err);
    if (getsockopt(fd, SOL_SOCKET, SO_ERROR, &err, &len) != 0) {
        return V380_NET_ERROR;
    }
    return (err == 0) ? V380_NET_OK : V380_NET_ERROR;
}

v380_net_err v380_net_write(int fd, const uint8_t *buf, size_t *len)
{
    if (!V380_ASSERT(fd >= 0) || !V380_ASSERT(buf != NULL) ||
        !V380_ASSERT(len != NULL)) {
        return V380_NET_ERROR;
    }
    if (*len == 0) {
        return V380_NET_OK;
    }
    ssize_t w = write(fd, buf, *len);
    if (w < 0) {
        return is_retry_errno(errno) ? V380_NET_WOULD_BLOCK : V380_NET_ERROR;
    }
    if (w == 0) {
        return V380_NET_ERROR;
    }
    if (!V380_ASSERT((size_t)w <= *len)) {
        return V380_NET_ERROR;
    }
    *len -= (size_t)w;
    return (*len == 0) ? V380_NET_OK : V380_NET_WOULD_BLOCK;
}

v380_net_err v380_net_read(int fd, uint8_t *buf, size_t cap, size_t *len)
{
    if (!V380_ASSERT(fd >= 0) || !V380_ASSERT(buf != NULL) ||
        !V380_ASSERT(cap > 0) || !V380_ASSERT(len != NULL) ||
        !V380_ASSERT(*len <= cap)) {
        return V380_NET_ERROR;
    }
    if (*len == cap) {
        return V380_NET_OK; /* caller must consume before reading more */
    }
    ssize_t r = read(fd, buf + *len, cap - *len);
    if (r < 0) {
        return is_retry_errno(errno) ? V380_NET_WOULD_BLOCK : V380_NET_ERROR;
    }
    if (r == 0) {
        return V380_NET_EOF;
    }
    *len += (size_t)r;
    return V380_NET_OK;
}

v380_net_err v380_net_close(int fd)
{
    if (!V380_ASSERT(fd >= 0)) {
        return V380_NET_ERROR;
    }
    /* Linux closes the descriptor even when close reports EINTR, so a
     * single call is correct; other failures are reported to the caller
     * (rule 7), which logs them. */
    return (close(fd) == 0) ? V380_NET_OK : V380_NET_ERROR;
}
