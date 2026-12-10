/* SPDX-License-Identifier: GPL-2.0-only */

/* Test-only mock V380 camera endpoint (PLAN.md section 17). Serves the full
 * documented handshake on loopback, dispatching each connection by its
 * leading command so parallel cameras/streams interleave freely:
 *
 *   - cmd 1167: validates the envelope layout, replies 256 bytes (1168)
 *     with the configured result code and a synthetic ticket.
 *   - cmd 377: validates the ticket, replies 16 bytes (477).
 *   - cmd 301: optionally sends the 6-byte zero ack, replies 32 bytes
 *     (401) with synthetic negotiated values, then validates cmd 303 and
 *     sends a few synthetic frames.
 *
 * Modes: normal | ack | close | truncate | early | noprelogin |
 * badprelogin | badmedia | delay:<ms> | mediadelay:<ms>. Prints "ready
 * <port>" once bound (port 0 picks an ephemeral port), "media_done
 * quality=<n>" after each validated cmd 303, and "bad<what>" lines on
 * protocol violations. Serves connections sequentially until SIGTERM.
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

#define AUTH_REQ_SIZE 520
#define AUTH_RESP_SIZE 256
#define LOGIN_REQ_SIZE 256
#define MEDIA_RESP_SIZE 32
#define MEDIA_START_TOKEN 0x00003001u
#define MAX_CONNECTIONS 256
#define RECV_TIMEOUT_SEC 5
#define FRAMES_SENT 3
/* The ticket every 1168 response carries; 377/301 must echo it. */
#define MOCK_TICKET 0x5a5a5a5au

typedef enum {
    MODE_NORMAL = 0,
    MODE_ACK,        /* send the 6-byte zero ack before resp401 */
    MODE_CLOSE,      /* close after reading the current phase's request */
    MODE_TRUNCATE,   /* send half the current phase's response, then close */
    MODE_EARLY_CLOSE,/* close immediately after accept, before the request */
    MODE_NOPRELOGIN, /* close the prelogin connection without a response */
    MODE_BAD_PRELOGIN,  /* 477 with a failure result */
    MODE_BAD_MEDIA,     /* 401 with a failure result */
} mock_mode;

static mock_mode mode = MODE_NORMAL;
static int extra_delay_ms = 0;      /* delay before every response */
static int media_delay_ms = 0;      /* delay before the 401 response */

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

static void wr_le16(uint8_t *p, uint16_t v)
{
    p[0] = (uint8_t)(v & 0xffu);
    p[1] = (uint8_t)((v >> 8) & 0xffu);
}

static void build_auth_response(uint8_t *r, uint32_t result, uint32_t device_id)
{
    memset(r, 0, AUTH_RESP_SIZE);
    wr_le32(r + 0, 1168u);
    wr_le32(r + 4, result);
    wr_le32(r + 8, 7u); /* result value */
    r[12] = 31u;        /* device version (v31) */
    wr_le32(r + 13, MOCK_TICKET);
    wr_le32(r + 17, 0xa5a5a5a5u); /* session (synthetic) */
    r[21] = 1u; /* device type */
    r[22] = 2u; /* camera type */
    wr_le32(r + 59, device_id);
    r[63] = 1u; /* channels */
    r[64] = 1u; /* audio capable */
    r[66] = 0u; /* no speak */
    r[67] = 1u; /* ptz capable */
    r[71 + 7] = 3u;   /* light bits */
    r[71 + 9] = 1u;   /* starlight */
    r[71 + 12] = 10u; /* zoom */
    r[71 + 14] = 2u;  /* ptz type */
}

static void build_media_response(uint8_t *r, uint32_t result,
                                 uint32_t quality)
{
    memset(r, 0, MEDIA_RESP_SIZE);
    wr_le32(r + 0, 401u);
    wr_le32(r + 4, result);
    wr_le16(r + 8, 20u); /* negotiated FPS */
    if (quality == 1u) {
        wr_le32(r + 10, 1280u);
        wr_le32(r + 14, 720u);
    } else {
        wr_le32(r + 10, 640u);
        wr_le32(r + 14, 360u);
    }
    wr_le32(r + 18, 1400u); /* max packet size */
    r[22] = 0u;             /* audio frequency code */
    r[23] = 8u;             /* audio bits (PCMA) */
    r[24] = 1u;             /* audio channels */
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

/* Auth phase: the 520-byte cmd 1167 arrived; validate and answer 1168. */
static void handle_auth(int fd, uint32_t result, const uint8_t *cmd)
{
    uint8_t req[AUTH_REQ_SIZE - 4];
    uint8_t resp[AUTH_RESP_SIZE];
    if (read_exact(fd, req, sizeof(req)) != 0) {
        return;
    }
    assert(rd_le32(cmd) == 1167u);
    if ((rd_le32(req + 0) != 120u) || (req[4] != 0x1f)) {
        printf("badauth\n");
        fflush(stdout);
        return;
    }
    uint32_t device_id = rd_le32(req + 5);
    if (extra_delay_ms > 0) {
        sleep_ms(extra_delay_ms);
    }
    if (mode == MODE_CLOSE) {
        return; /* close after reading the request */
    }
    build_auth_response(resp, result, device_id);
    size_t n = (mode == MODE_TRUNCATE) ? AUTH_RESP_SIZE / 2 : AUTH_RESP_SIZE;
    (void)write_all(fd, resp, n);
}

/* Prelogin phase: the 256-byte cmd 377 arrived; validate and answer 477. */
static void handle_prelogin(int fd, const uint8_t *cmd)
{
    uint8_t req[LOGIN_REQ_SIZE - 4];
    uint8_t resp[16];
    if (read_exact(fd, req, sizeof(req)) != 0) {
        return;
    }
    assert(rd_le32(cmd) == 377u);
    if (rd_le32(req + 4) != MOCK_TICKET) {
        printf("badticket\n");
        fflush(stdout);
        return;
    }
    if (mode == MODE_NOPRELOGIN) {
        return; /* documented failure: no 477 at all */
    }
    if (extra_delay_ms > 0) {
        sleep_ms(extra_delay_ms);
    }
    if (mode == MODE_CLOSE) {
        return;
    }
    memset(resp, 0, sizeof(resp));
    wr_le32(resp + 0, 477u);
    uint32_t result = (mode == MODE_BAD_PRELOGIN) ? 1002u : 1001u;
    wr_le32(resp + 4, result);
    size_t n = (mode == MODE_TRUNCATE) ? 8u : 16u;
    (void)write_all(fd, resp, n);
}

/* Media phase: cmd 303 arrived after resp401; validate the token and send
 * a few synthetic video fragments. Unlike the other phases the accept loop
 * has not pre-read the command, so the full 256-byte request is read
 * here. */
static void serve_stream(int fd, uint32_t quality)
{
    uint8_t req[LOGIN_REQ_SIZE];
    if (read_exact(fd, req, sizeof(req)) != 0) {
        return;
    }
    if ((rd_le32(req + 0) != 303u) ||
        (rd_le32(req + 4) != MEDIA_START_TOKEN)) {
        printf("bad303\n");
        fflush(stdout);
        return;
    }
    printf("media_done quality=%u\n", (unsigned)quality);
    fflush(stdout);
    /* One-fragment synthetic frames: 12-byte header + payload (I-frame,
     * then P-frames). Not decodable H.264; M2 only drains bytes. */
    uint8_t frame[12 + 16];
    memset(frame, 0, sizeof(frame));
    frame[0] = 0x7fu;
    frame[3] = 1u; /* total fragments */
    frame[5] = 0u; /* current fragment */
    wr_le16(frame + 7, 16u); /* payload length */
    memset(frame + 12, 0xaa, 16);
    for (int i = 0; i < FRAMES_SENT; i++) {
        frame[1] = (i == 0) ? (uint8_t)0x00u : (uint8_t)0x01u;
        if (write_all(fd, frame, sizeof(frame)) != 0) {
            return;
        }
        sleep_ms(100);
    }
    /* Keep the media connection open briefly, then close: the service
     * sees an orderly shutdown and reconnects through its backoff. */
    sleep_ms(500);
}

/* Media phase: the 256-byte cmd 301 arrived; validate and answer 401
 * (with the optional ack), then expect cmd 303. */
static void handle_media(int fd, const uint8_t *cmd)
{
    uint8_t req[LOGIN_REQ_SIZE - 4];
    uint8_t ack[6] = { 0 };
    uint8_t resp[MEDIA_RESP_SIZE];
    if (read_exact(fd, req, sizeof(req)) != 0) {
        return;
    }
    assert(rd_le32(cmd) == 301u);
    /* req is the request after the leading command: the ticket sits at
     * absolute offset 14 (req + 10) and the quality at absolute 26. */
    if (rd_le32(req + 10) != MOCK_TICKET) {
        printf("badticket\n");
        fflush(stdout);
        return;
    }
    uint32_t quality = rd_le32(req + 22);
    if (quality > 1u) {
        printf("badquality\n");
        fflush(stdout);
        return;
    }
    if (media_delay_ms > 0) {
        sleep_ms(media_delay_ms);
    }
    if (mode == MODE_CLOSE) {
        return;
    }
    if (mode == MODE_ACK) {
        (void)write_all(fd, ack, sizeof(ack));
    }
    uint32_t result = (mode == MODE_BAD_MEDIA) ? 1002u : 1001u;
    build_media_response(resp, result, quality);
    size_t n = (mode == MODE_TRUNCATE) ? MEDIA_RESP_SIZE / 2
                                       : MEDIA_RESP_SIZE;
    if (write_all(fd, resp, n) != 0) {
        return;
    }
    if (mode == MODE_TRUNCATE) {
        return;
    }
    if (result != 1001u) {
        return; /* the service must not send 303 on a failure result */
    }
    serve_stream(fd, quality);
}

int main(int argc, char **argv)
{
    signal(SIGPIPE, SIG_IGN);
    if ((argc < 3) || (argc > 4)) {
        fprintf(stderr,
                "usage: mock_camera <port> <auth-result> [normal|ack|close|"
                "truncate|early|noprelogin|badprelogin|badmedia|delay:<ms>|"
                "mediadelay:<ms>]\n");
        return 2;
    }
    int port = atoi(argv[1]);
    assert(port >= 0 && port <= 65535);
    uint32_t result = (uint32_t)strtoul(argv[2], NULL, 10);
    if (argc == 4) {
        const char *m = argv[3];
        if (strcmp(m, "ack") == 0) {
            mode = MODE_ACK;
        } else if (strcmp(m, "close") == 0) {
            mode = MODE_CLOSE;
        } else if (strcmp(m, "truncate") == 0) {
            mode = MODE_TRUNCATE;
        } else if (strcmp(m, "early") == 0) {
            mode = MODE_EARLY_CLOSE;
        } else if (strcmp(m, "noprelogin") == 0) {
            mode = MODE_NOPRELOGIN;
        } else if (strcmp(m, "badprelogin") == 0) {
            mode = MODE_BAD_PRELOGIN;
        } else if (strcmp(m, "badmedia") == 0) {
            mode = MODE_BAD_MEDIA;
        } else if (strncmp(m, "delay:", 6) == 0) {
            extra_delay_ms = atoi(m + 6);
            assert(extra_delay_ms >= 0 && extra_delay_ms <= 30000);
        } else if (strncmp(m, "mediadelay:", 11) == 0) {
            media_delay_ms = atoi(m + 11);
            assert(media_delay_ms >= 0 && media_delay_ms <= 30000);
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

    uint8_t cmd[4];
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
        if (read_exact(fd, cmd, sizeof(cmd)) == 0) {
            switch (rd_le32(cmd)) {
            case 1167u:
                handle_auth(fd, result, cmd);
                break;
            case 377u:
                handle_prelogin(fd, cmd);
                break;
            case 301u:
                handle_media(fd, cmd);
                break;
            default:
                printf("badcmd %u\n", (unsigned)rd_le32(cmd));
                fflush(stdout);
                break;
            }
        }
        close(fd);
    }
    close(ls);
    return 0;
}
