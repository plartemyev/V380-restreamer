/* SPDX-License-Identifier: GPL-2.0-only */

/* Net helper unit tests (PLAN.md sections 7, 17): nonblocking write/read
 * progress, WOULD_BLOCK reporting, EOF detection, and parameter validation,
 * exercised over loopback socket pairs. */

#include "test_util.h"
#include "v380/net.h"

#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

/* Marks both ends nonblocking (socketpair sockets are blocking by default). */
static int make_pair(int fds[2])
{
    if (socketpair(AF_UNIX, SOCK_STREAM, 0, fds) != 0) {
        return -1;
    }
    for (int i = 0; i < 2; i++) {
        int fl = fcntl(fds[i], F_GETFL, 0);
        if ((fl < 0) || (fcntl(fds[i], F_SETFL, fl | O_NONBLOCK) != 0)) {
            return -1;
        }
    }
    return 0;
}

static int write_read_roundtrip(void)
{
    int fds[2];
    CHECK(make_pair(fds) == 0);
    uint8_t out[300];
    for (size_t i = 0; i < sizeof(out); i++) {
        out[i] = (uint8_t)i;
    }
    /* One helper call may write fewer bytes than requested; keep feeding
     * until the helper reports completion (bounded: socket buffers hold
     * far more than 300 bytes). */
    size_t left = sizeof(out);
    for (int i = 0; (i < 64) && (left > 0); i++) {
        v380_net_err rc = v380_net_write(fds[0], out + (sizeof(out) - left),
                                         &left);
        CHECK((rc == V380_NET_OK) || (rc == V380_NET_WOULD_BLOCK));
    }
    CHECK(left == 0);
    CHECK(v380_net_write(fds[0], out, &left) == V380_NET_OK); /* len 0: OK */

    uint8_t in[300];
    size_t got = 0;
    for (int i = 0; (i < 64) && (got < sizeof(in)); i++) {
        v380_net_err rc = v380_net_read(fds[1], in, sizeof(in), &got);
        CHECK((rc == V380_NET_OK) || (rc == V380_NET_WOULD_BLOCK));
    }
    CHECK(got == sizeof(in));
    CHECK(memcmp(in, out, sizeof(in)) == 0);

    /* Drained socket reports WOULD_BLOCK, not EOF or error. */
    size_t more = 0;
    CHECK(v380_net_read(fds[1], in, sizeof(in), &more) ==
          V380_NET_WOULD_BLOCK);
    /* Full buffer reports OK without calling read (caller must consume). */
    (void)memset(in, 0, sizeof(in));
    CHECK(v380_net_read(fds[1], in, sizeof(in), &got) == V380_NET_OK);

    CHECK(v380_net_close(fds[0]) == V380_NET_OK);
    CHECK(v380_net_close(fds[1]) == V380_NET_OK);
    return 0;
}

static int eof_detection(void)
{
    int fds[2];
    CHECK(make_pair(fds) == 0);
    uint8_t buf[16];
    size_t len = 0;
    CHECK(v380_net_close(fds[0]) == V380_NET_OK);
    v380_net_err rc = V380_NET_OK;
    for (int i = 0; i < 64; i++) {
        rc = v380_net_read(fds[1], buf, sizeof(buf), &len);
        if (rc != V380_NET_WOULD_BLOCK) {
            break;
        }
    }
    CHECK(rc == V380_NET_EOF);
    CHECK(v380_net_close(fds[1]) == V380_NET_OK);
    return 0;
}

static int fill_would_block(void)
{
    int fds[2];
    CHECK(make_pair(fds) == 0);
    uint8_t chunk[4096];
    (void)memset(chunk, 0x7f, sizeof(chunk));
    size_t left = sizeof(chunk);
    bool blocked = false;
    /* Bounded fill loop: socket buffers are finite, so WOULD_BLOCK must
     * appear within a fixed number of full-chunk writes. */
    for (int i = 0; i < 4096; i++) {
        v380_net_err rc = v380_net_write(fds[0], chunk, &left);
        if (rc == V380_NET_WOULD_BLOCK) {
            blocked = true;
            break;
        }
        CHECK(rc == V380_NET_OK);
        left = sizeof(chunk);
    }
    CHECK(blocked);
    CHECK(v380_net_close(fds[0]) == V380_NET_OK);
    CHECK(v380_net_close(fds[1]) == V380_NET_OK);
    return 0;
}

/* A short send buffer forces a partial write: the helper must report
 * WOULD_BLOCK, decrement *len by exactly the bytes accepted, and leave the
 * caller able to continue from the new offset. */
static int partial_write_progress(void)
{
    int fds[2];
    CHECK(make_pair(fds) == 0);
    int small = 1024;
    CHECK(setsockopt(fds[0], SOL_SOCKET, SO_SNDBUF, &small, sizeof(small)) == 0);
    static uint8_t buf[65536];
    (void)memset(buf, 0x5a, sizeof(buf));
    size_t left = sizeof(buf);
    CHECK(v380_net_write(fds[0], buf, &left) == V380_NET_WOULD_BLOCK);
    CHECK(left > 0);
    CHECK(left < sizeof(buf));
    CHECK(v380_net_close(fds[0]) == V380_NET_OK);
    CHECK(v380_net_close(fds[1]) == V380_NET_OK);
    return 0;
}

static int param_validation(void)
{
    uint8_t buf[16] = { 0 };
    size_t len = 0;
    CHECK(v380_net_write(-1, buf, &len) == V380_NET_ERROR);
    CHECK(v380_net_write(-1, NULL, &len) == V380_NET_ERROR);
    CHECK(v380_net_write(-1, buf, NULL) == V380_NET_ERROR);
    CHECK(v380_net_read(-1, buf, sizeof(buf), &len) == V380_NET_ERROR);
    CHECK(v380_net_read(-1, NULL, sizeof(buf), &len) == V380_NET_ERROR);
    CHECK(v380_net_read(-1, buf, 0, &len) == V380_NET_ERROR);
    CHECK(v380_net_read(-1, buf, sizeof(buf), NULL) == V380_NET_ERROR);
    len = sizeof(buf) + 1;
    CHECK(v380_net_read(-1, buf, sizeof(buf), &len) == V380_NET_ERROR);
    len = 0;
    CHECK(v380_net_read(-1, buf, sizeof(buf), &len) == V380_NET_ERROR);
    CHECK(v380_net_connect_finish(-1) == V380_NET_ERROR);
    CHECK(v380_net_close(-1) == V380_NET_ERROR);
    int fd = -1;
    CHECK(v380_net_connect_start(0, 0, &fd) == V380_NET_ERROR);
    CHECK(v380_net_connect_start(0, 8800, NULL) == V380_NET_ERROR);
    /* Loopback port 1 has no listener in test environments: the refusal is
     * reported either synchronously (ERROR) or via EINPROGRESS (OK); both
     * outcomes are valid, the full path is exercised by the integration
     * test against the mock camera. */
    v380_net_err crc = v380_net_connect_start(0x7f000001u, 1, &fd);
    CHECK((crc == V380_NET_ERROR) || (crc == V380_NET_OK));
    if (crc == V380_NET_OK) {
        CHECK(fd >= 0);
        CHECK(v380_net_close(fd) == V380_NET_OK);
    } else {
        CHECK(fd == -1);
    }
    return 0;
}

static int address_helpers(void)
{
    v380_ip_addr a;
    v380_ip_addr b;
    char str[V380_IP_STR_MAX];
    CHECK(v380_net_ip_parse("127.0.0.1", 9u, &a));
    CHECK(a.family == AF_INET);
    CHECK(v380_net_ip_is_loopback(&a));
    CHECK(!v380_net_ip_is_any(&a));
    CHECK(v380_net_ip_format(&a, str, sizeof(str)));
    CHECK(strcmp(str, "127.0.0.1") == 0);

    CHECK(v380_net_ip_parse("::1", 3u, &b));
    CHECK(b.family == AF_INET6);
    CHECK(v380_net_ip_is_loopback(&b));
    CHECK(!v380_net_ip_is_any(&b));
    CHECK(v380_net_ip_format(&b, str, sizeof(str)));
    CHECK(strcmp(str, "::1") == 0);
    CHECK(!v380_net_ip_equal(&a, &b));
    CHECK(v380_net_ip_equal(&b, &b));

    CHECK(v380_net_ip_parse("::", 2u, &b));
    CHECK(v380_net_ip_is_any(&b));
    CHECK(!v380_net_ip_is_loopback(&b));

    /* IPv4-mapped IPv6 normalizes to IPv4. */
    CHECK(v380_net_ip_parse("::ffff:192.0.2.7", 16u, &b));
    CHECK(b.family == AF_INET);
    CHECK(v380_net_ip_format(&b, str, sizeof(str)));
    CHECK(strcmp(str, "192.0.2.7") == 0);

    CHECK(!v380_net_ip_parse("not-an-ip", 9u, &b));
    CHECK(!v380_net_ip_parse("", 0u, &b));
    CHECK(!v380_net_ip_parse("2001:db8::1%eth0", 16u, &b));
    CHECK(!v380_net_ip_format(&a, str, 4u));

    v380_ip_addr v6;
    CHECK(v380_net_ip_parse("2001:db8::10", 12u, &v6));
    struct sockaddr_storage ss;
    socklen_t slen = v380_net_to_sockaddr(&v6, 8554u, &ss);
    CHECK(slen == (socklen_t)sizeof(struct sockaddr_in6));
    CHECK(v380_net_sockaddr_len((const struct sockaddr *)&ss) == slen);
    CHECK(v380_net_sockaddr_port((const struct sockaddr *)&ss) == 8554u);
    v380_ip_addr back;
    CHECK(v380_net_from_sockaddr((const struct sockaddr *)&ss, slen, &back));
    CHECK(v380_net_ip_equal(&v6, &back));

    struct sockaddr_in6 mapped;
    (void)memset(&mapped, 0, sizeof(mapped));
    mapped.sin6_family = AF_INET6;
    CHECK(inet_pton(AF_INET6, "::ffff:127.0.0.1", &mapped.sin6_addr) == 1);
    socklen_t mlen = (socklen_t)sizeof(mapped);
    CHECK(
        v380_net_from_sockaddr((const struct sockaddr *)&mapped, mlen, &back));
    CHECK(back.family == AF_INET);
    CHECK(v380_net_ip_format(&back, str, sizeof(str)));
    CHECK(strcmp(str, "127.0.0.1") == 0);
    CHECK(!v380_net_from_sockaddr((const struct sockaddr *)&mapped, 2u, &back));
    return 0;
}

int main(void)
{
    RUN(write_read_roundtrip);
    RUN(eof_detection);
    RUN(fill_would_block);
    RUN(partial_write_progress);
    RUN(param_validation);
    RUN(address_helpers);
    return test_report();
}
