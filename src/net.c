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

void v380_net_ipv4(uint32_t net, v380_ip_addr *out)
{
    if (!V380_ASSERT(out != NULL)) {
        return;
    }
    (void)memset(out, 0, sizeof(*out));
    out->family = (uint8_t)AF_INET;
    (void)memcpy(out->bytes, &net, 4u);
}

bool v380_net_ip_parse(const char *s, size_t n, v380_ip_addr *out)
{
    if (!V380_ASSERT(s != NULL) || !V380_ASSERT(out != NULL)) {
        return false;
    }
    char buf[INET6_ADDRSTRLEN];
    if ((n == 0u) || (n >= sizeof(buf))) {
        return false;
    }
    (void)memcpy(buf, s, n);
    buf[n] = '\0';
    (void)memset(out, 0, sizeof(*out));
    bool v6 = (memchr(buf, ':', n) != NULL);
    if (v6) {
        struct in6_addr a6;
        if (inet_pton(AF_INET6, buf, &a6) != 1) {
            return false;
        }
        if (IN6_IS_ADDR_V4MAPPED(&a6)) {
            out->family = (uint8_t)AF_INET;
            (void)memcpy(out->bytes, a6.s6_addr + 12u, 4u);
            return true;
        }
        out->family = (uint8_t)AF_INET6;
        (void)memcpy(out->bytes, a6.s6_addr, 16u);
        return true;
    }
    struct in_addr a4;
    if (inet_pton(AF_INET, buf, &a4) != 1) {
        return false;
    }
    out->family = (uint8_t)AF_INET;
    (void)memcpy(out->bytes, &a4.s_addr, 4u);
    return true;
}

bool v380_net_ip_format(const v380_ip_addr *ip, char *out, size_t cap)
{
    if (!V380_ASSERT(ip != NULL) || !V380_ASSERT(out != NULL) ||
        !V380_ASSERT(cap > 0u)) {
        return false;
    }
    if (ip->family == (uint8_t)AF_INET) {
        return inet_ntop(AF_INET, ip->bytes, out, (socklen_t)cap) != NULL;
    }
    if (ip->family == (uint8_t)AF_INET6) {
        return inet_ntop(AF_INET6, ip->bytes, out, (socklen_t)cap) != NULL;
    }
    return false;
}

bool v380_net_ip_equal(const v380_ip_addr *a, const v380_ip_addr *b)
{
    if (!V380_ASSERT(a != NULL) || !V380_ASSERT(b != NULL)) {
        return false;
    }
    if (a->family != b->family) {
        return false;
    }
    if (a->family == (uint8_t)AF_INET) {
        return memcmp(a->bytes, b->bytes, 4u) == 0;
    }
    if (a->family == (uint8_t)AF_INET6) {
        return memcmp(a->bytes, b->bytes, 16u) == 0;
    }
    return false;
}

bool v380_net_ip_is_loopback(const v380_ip_addr *ip)
{
    if (!V380_ASSERT(ip != NULL)) {
        return false;
    }
    if (ip->family == (uint8_t)AF_INET) {
        return ip->bytes[0] == 127u;
    }
    if (ip->family == (uint8_t)AF_INET6) {
        struct in6_addr a6;
        (void)memcpy(&a6, ip->bytes, 16u);
        return IN6_IS_ADDR_LOOPBACK(&a6);
    }
    return false;
}

bool v380_net_ip_is_any(const v380_ip_addr *ip)
{
    if (!V380_ASSERT(ip != NULL)) {
        return false;
    }
    if (ip->family == (uint8_t)AF_INET) {
        for (size_t i = 0u; i < 4u; i++) {
            if (ip->bytes[i] != 0u) {
                return false;
            }
        }
        return true;
    }
    if (ip->family == (uint8_t)AF_INET6) {
        struct in6_addr a6;
        (void)memcpy(&a6, ip->bytes, 16u);
        return IN6_IS_ADDR_UNSPECIFIED(&a6);
    }
    return false;
}

socklen_t v380_net_to_sockaddr(const v380_ip_addr *ip, uint16_t port,
                               struct sockaddr_storage *out)
{
    if (!V380_ASSERT(ip != NULL) || !V380_ASSERT(out != NULL)) {
        return 0u;
    }
    (void)memset(out, 0, sizeof(*out));
    if (ip->family == (uint8_t)AF_INET) {
        struct sockaddr_in sa;
        (void)memset(&sa, 0, sizeof(sa));
        sa.sin_family = AF_INET;
        sa.sin_port = htons(port);
        (void)memcpy(&sa.sin_addr, ip->bytes, 4u);
        (void)memcpy(out, &sa, sizeof(sa));
        return (socklen_t)sizeof(sa);
    }
    if (ip->family == (uint8_t)AF_INET6) {
        struct sockaddr_in6 sa;
        (void)memset(&sa, 0, sizeof(sa));
        sa.sin6_family = AF_INET6;
        sa.sin6_port = htons(port);
        (void)memcpy(&sa.sin6_addr, ip->bytes, 16u);
        (void)memcpy(out, &sa, sizeof(sa));
        return (socklen_t)sizeof(sa);
    }
    return 0u;
}

bool v380_net_from_sockaddr(const struct sockaddr *sa, socklen_t len,
                            v380_ip_addr *out)
{
    if (!V380_ASSERT(sa != NULL) || !V380_ASSERT(out != NULL)) {
        return false;
    }
    (void)memset(out, 0, sizeof(*out));
    if (sa->sa_family == AF_INET) {
        if (len < (socklen_t)sizeof(struct sockaddr_in)) {
            return false;
        }
        struct sockaddr_in sin;
        (void)memcpy(&sin, sa, sizeof(sin));
        out->family = (uint8_t)AF_INET;
        (void)memcpy(out->bytes, &sin.sin_addr, 4u);
        return true;
    }
    if (sa->sa_family == AF_INET6) {
        if (len < (socklen_t)sizeof(struct sockaddr_in6)) {
            return false;
        }
        struct sockaddr_in6 sin6;
        (void)memcpy(&sin6, sa, sizeof(sin6));
        if (IN6_IS_ADDR_V4MAPPED(&sin6.sin6_addr)) {
            out->family = (uint8_t)AF_INET;
            (void)memcpy(out->bytes, sin6.sin6_addr.s6_addr + 12u, 4u);
            return true;
        }
        out->family = (uint8_t)AF_INET6;
        (void)memcpy(out->bytes, sin6.sin6_addr.s6_addr, 16u);
        return true;
    }
    return false;
}

socklen_t v380_net_sockaddr_len(const struct sockaddr *sa)
{
    if (!V380_ASSERT(sa != NULL)) {
        return 0u;
    }
    if (sa->sa_family == AF_INET) {
        return (socklen_t)sizeof(struct sockaddr_in);
    }
    if (sa->sa_family == AF_INET6) {
        return (socklen_t)sizeof(struct sockaddr_in6);
    }
    return 0u;
}

uint16_t v380_net_sockaddr_port(const struct sockaddr *sa)
{
    if (!V380_ASSERT(sa != NULL)) {
        return 0u;
    }
    if (sa->sa_family == AF_INET) {
        struct sockaddr_in sin;
        (void)memcpy(&sin, sa, sizeof(sin));
        return ntohs(sin.sin_port);
    }
    if (sa->sa_family == AF_INET6) {
        struct sockaddr_in6 sin6;
        (void)memcpy(&sin6, sa, sizeof(sin6));
        return ntohs(sin6.sin6_port);
    }
    return 0u;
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
