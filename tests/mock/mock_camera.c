/* SPDX-License-Identifier: GPL-2.0-only */

/* Test-only mock V380 auth endpoint (PLAN.md section 17). Serves scripted
 * cmd 1168 responses on loopback: configurable result code, response delay,
 * truncated responses, or an immediate close. Prints "ready <port>" once
 * bound (port 0 picks an ephemeral port) and serves connections
 * sequentially until SIGTERM/SIGINT.
 *
 * Harness code: follows the Power-of-Ten rules where practical and uses
 * plain assert(). No real device data; synthetic fields only. */

#include <arpa/inet.h>
#include <assert.h>
#include <errno.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <time.h>
#include <unistd.h>

#define REQ_SIZE 520
#define RESP_SIZE 256
#define MAX_CONNECTIONS 256
#define RECV_TIMEOUT_SEC 5

typedef enum {
    MODE_NORMAL = 0,
    MODE_CLOSE,       /* close right after the request */
    MODE_TRUNCATE,    /* send half a response, then close */
    MODE_EARLY_CLOSE, /* close immediately after accept, before the request */
} mock_mode;

static uint32_t rd_le32(const uint8_t *p)
{
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) | ((uint32_t)p[2] << 16) |
           ((uint32_t)p[3] << 24);
}

static void wr_le32(uint8_t *p, uint32_t v)
{
    p[0] = (uint8_t)(v & 0xffu);
    p[1] = (uint8_t)((v >> 8) & 0xffu);
    p[2] = (uint8_t)((v >> 16) & 0xffu);
    p[3] = (uint8_t)((v >> 24) & 0xffu);
}

static void build_response(uint8_t *r, uint32_t result, uint32_t device_id)
{
    memset(r, 0, RESP_SIZE);
    wr_le32(r + 0, 1168u);
    wr_le32(r + 4, result);
    wr_le32(r + 8, 7u); /* result value */
    r[12] = 31u;        /* device version (v31) */
    wr_le32(r + 13, 0x5a5a5a5au); /* auth ticket (synthetic) */
    wr_le32(r + 17, 0xa5a5a5a5u); /* session (synthetic) */
    r[21] = 1u; /* device type */
    r[22] = 2u; /* camera type */
    r[25] = 0;  /* no domain */
    wr_le32(r + 59, device_id);
    r[63] = 1u; /* channels */
    r[64] = 1u; /* audio capable */
    r[66] = 0u; /* no speak */
    r[67] = 1u; /* ptz capable */
    r[68] = 0u; /* no reverse */
    r[71 + 7] = 3u; /* light bits */
    r[71 + 9] = 1u; /* starlight */
    r[71 + 12] = 10u; /* zoom */
    r[71 + 14] = 2u;  /* ptz type */
}

/* Reads exactly len bytes or gives up after the socket timeout. */
static int read_exact(int fd, uint8_t *buf, size_t len)
{
    size_t got = 0;
    while (got < len) {
        ssize_t r = read(fd, buf + got, len - got);
        if (r < 0) {
            if (errno == EINTR) {
                continue;
            }
            return -1;
        }
        if (r == 0) {
            return -1;
        }
        got += (size_t)r;
    }
    return 0;
}

static int write_all(int fd, const uint8_t *buf, size_t len)
{
    size_t sent = 0;
    while (sent < len) {
        ssize_t w = write(fd, buf + sent, len - sent);
        if (w < 0) {
            if (errno == EINTR) {
                continue;
            }
            return -1;
        }
        sent += (size_t)w;
    }
    return 0;
}

static void sleep_ms(int ms)
{
    struct timespec ts = { .tv_sec = ms / 1000, .tv_nsec = (ms % 1000) *
                                                             1000000L };
    (void)nanosleep(&ts, NULL);
}

int main(int argc, char **argv)
{
    signal(SIGPIPE, SIG_IGN);
    if ((argc < 3) || (argc > 4)) {
        fprintf(stderr,
                "usage: mock_camera <port> <result> [normal|close|truncate|"
                "early|delay:<ms>]\n");
        return 2;
    }
    int port = atoi(argv[1]);
    assert(port >= 0 && port <= 65535);
    uint32_t result = (uint32_t)strtoul(argv[2], NULL, 10);
    mock_mode mode = MODE_NORMAL;
    int delay_ms = 0;
    if (argc == 4) {
        const char *m = argv[3];
        if (strcmp(m, "close") == 0) {
            mode = MODE_CLOSE;
        } else if (strcmp(m, "truncate") == 0) {
            mode = MODE_TRUNCATE;
        } else if (strcmp(m, "early") == 0) {
            mode = MODE_EARLY_CLOSE;
        } else if (strncmp(m, "delay:", 6) == 0) {
            delay_ms = atoi(m + 6);
            assert(delay_ms >= 0 && delay_ms <= 30000);
        } else if (strcmp(m, "normal") != 0) {
            fprintf(stderr, "unknown mode: %s\n", m);
            return 2;
        }
    }

    int ls = socket(AF_INET, SOCK_STREAM, 0);
    assert(ls >= 0);
    int one = 1;
    assert(setsockopt(ls, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one)) == 0);
    struct sockaddr_in sa;
    memset(&sa, 0, sizeof(sa));
    sa.sin_family = AF_INET;
    sa.sin_port = htons((uint16_t)port);
    sa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    assert(bind(ls, (struct sockaddr *)&sa, sizeof(sa)) == 0);
    assert(listen(ls, 8) == 0);
    struct sockaddr_in bound;
    socklen_t blen = sizeof(bound);
    assert(getsockname(ls, (struct sockaddr *)&bound, &blen) == 0);
    printf("ready %u\n", (unsigned)ntohs(bound.sin_port));
    fflush(stdout);

    uint8_t req[REQ_SIZE];
    uint8_t resp[RESP_SIZE];
    for (int conn = 0; conn < MAX_CONNECTIONS; conn++) {
        int fd = accept(ls, NULL, NULL);
        if (fd < 0) {
            if (errno == EINTR) {
                continue;
            }
            break;
        }
        if (mode == MODE_EARLY_CLOSE) {
            close(fd);
            continue;
        }
        struct timeval tv = { .tv_sec = RECV_TIMEOUT_SEC, .tv_usec = 0 };
        assert(setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv)) == 0);
        if (read_exact(fd, req, sizeof(req)) == 0) {
            /* Validate the request envelope the service must produce
             * (docs/PROTOCOL.md section 3.1). */
            assert(rd_le32(req + 0) == 1167u);
            assert(rd_le32(req + 4) == 120u);
            assert(req[8] == 0x1f);
            uint32_t device_id = rd_le32(req + 13);
            if (delay_ms > 0) {
                sleep_ms(delay_ms);
            }
            if (mode == MODE_CLOSE) {
                close(fd);
                continue;
            }
            build_response(resp, result, device_id);
            size_t n = (mode == MODE_TRUNCATE) ? RESP_SIZE / 2 : RESP_SIZE;
            (void)write_all(fd, resp, n);
        }
        close(fd);
    }
    close(ls);
    return 0;
}
