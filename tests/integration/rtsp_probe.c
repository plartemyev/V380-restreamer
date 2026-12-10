/* SPDX-License-Identifier: GPL-2.0-only */

/* Test-only RTSP client (PLAN.md section 17: "an in-tree RTSP test
 * client"). It runs one session against the service over TCP interleaved
 * or unicast UDP and checks what it receives: the DESCRIBE answer, the
 * SETUP parameters, the RTP-Info sequence number, keyframe gating (the
 * first access unit must carry parameter sets and an IDR slice), sequence
 * continuity, FU-A framing, marker bits, sender reports, and a clean
 * TEARDOWN.
 *
 * usage: rtsp_probe <rtsp-url> [tcp|udp] [seconds] [expect-describe=<code>]
 *        rtsp_probe --free-port        print a free TCP port and exit
 *
 * Prints one summary line and exits 0 when every check passed. Harness
 * code: it uses blocking sockets and may exit from anywhere. */

#include <arpa/inet.h>
#include <errno.h>
#include <netinet/in.h>
#include <poll.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <time.h>
#include <unistd.h>

#include "v380/log.h" /* V380_PRINTF_FMT, the project's format annotation */

#define PT_H264 96u
#define PT_SR 200u
#define PT_RR 201u
#define PT_BYE 203u
#define NAL_NON_IDR 1u
#define NAL_IDR 5u
#define NAL_SPS 7u
#define NAL_PPS 8u
#define NAL_FU_A 28u
#define RX_MAX (65536u + 8u) /* holds the largest interleaved frame */
#define RESP_MAX 16384u
#define REQUEST_MS 3000u
#define KEEPALIVE_MS 1000u
#define MAX_NALS 256
#define IO_TIMEOUT_US 500000

static int g_fd = -1;
static int g_rtp = -1;  /* client RTP socket of the UDP transport */
static int g_rtcp = -1; /* client RTCP socket of the UDP transport */
static int g_rtp_channel = 0;
static int g_rtcp_channel = 1;
static unsigned g_cseq = 0;
static char g_url[384];
static char g_host[64];
static unsigned g_port = 0;
static char g_session[64];
static uint32_t g_ssrc = 0;
static int g_have_ssrc = 0;
static unsigned g_server_rtcp_port = 0;

static uint8_t g_buf[RX_MAX];
static size_t g_len = 0;
static char g_resp[RESP_MAX];
static size_t g_resp_len = 0;
static int g_resp_status = -1; /* status of the complete response */
static int g_eof = 0;

/* RTP state and statistics. */
static uint32_t g_seq = 0;
static int g_have_seq = 0;
static uint32_t g_last_ts = 0; /* timestamp of the previous access unit */
static int g_have_last_ts = 0;
static uint32_t g_min_ts_delta = 0xffffffffu;
static unsigned g_info_seq = 0;
static int g_have_info_seq = 0;
static int g_fu_active = 0;
static int g_fu_type = 0;
static int au_sps = -1; /* NAL positions inside the current access unit */
static int au_pps = -1;
static int au_idr = -1;
static int au_non_idr = -1;
static int au_nals = 0;
static uint32_t g_unit_ts = 0; /* timestamp shared by the unit's packets */
static unsigned long g_packets = 0;
static unsigned long g_bytes = 0;
static unsigned long g_aus = 0;
static unsigned long g_keyframes = 0;
static unsigned long g_p_frames = 0;
static unsigned long g_sr = 0;
static unsigned long g_keepalives = 0;

static void die(const char *fmt, ...) V380_PRINTF_FMT(1, 2);

static void die(const char *fmt, ...)
{
    va_list ap;
    fprintf(stderr, "rtsp_probe: FAIL ");
    va_start(ap, fmt);
    vfprintf(stderr, fmt, ap);
    va_end(ap);
    fputc('\n', stderr);
    exit(1);
}

static uint64_t now_ms(void)
{
    struct timespec ts;
    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0) {
        die("clock_gettime");
    }
    return ((uint64_t)ts.tv_sec * 1000u) + ((uint64_t)ts.tv_nsec / 1000000u);
}

static uint32_t be32(const uint8_t *p)
{
    return ((uint32_t)p[0] << 24u) | ((uint32_t)p[1] << 16u) |
           ((uint32_t)p[2] << 8u) | (uint32_t)p[3];
}

static void set_timeout(int fd)
{
    struct timeval tv = {.tv_sec = 0, .tv_usec = IO_TIMEOUT_US};
    if (setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv)) != 0) {
        die("setsockopt(SO_RCVTIMEO)");
    }
}

/* --- response text ---------------------------------------------------------
 */

/* Header value of the current response into out, or NULL when absent. */
static const char *header_value(const char *name, char *out, size_t cap)
{
    const char *p = strstr(g_resp, name);
    size_t n;
    if (p == NULL) {
        return NULL;
    }
    p += strlen(name);
    n = strcspn(p, "\r\n");
    if (n >= cap) {
        die("header %.20s too long", name);
    }
    memcpy(out, p, n);
    out[n] = '\0';
    return out;
}

static void require_header(const char *name)
{
    char value[256];
    if (header_value(name, value, sizeof(value)) == NULL) {
        die("response lacks %.20s: %.200s", name, g_resp);
    }
}

static void on_text(const uint8_t *p, size_t n)
{
    const char *head;
    const char *cl;
    size_t head_len = 0;
    unsigned long body_len = 0;
    if ((g_resp_status >= 0) || (g_resp_len + n + 1u > sizeof(g_resp))) {
        die("unexpected response data");
    }
    memcpy(g_resp + g_resp_len, p, n);
    g_resp_len += n;
    g_resp[g_resp_len] = '\0';
    head = strstr(g_resp, "\r\n\r\n");
    if (head == NULL) {
        return;
    }
    head_len = (size_t)(head - g_resp) + 4u;
    cl = strstr(g_resp, "\r\nContent-Length: ");
    if (cl != NULL) {
        body_len = strtoul(cl + 18, NULL, 10);
    }
    if (g_resp_len >= head_len + body_len) {
        g_resp_status = atoi(g_resp + 9);
    }
}

/* --- RTP checks ------------------------------------------------------------
 */

static void au_reset(void)
{
    au_sps = -1;
    au_pps = -1;
    au_idr = -1;
    au_non_idr = -1;
    au_nals = 0;
}

/* Records the type of the next NAL unit of the current access unit. */
static void au_add(unsigned type)
{
    if (au_nals >= MAX_NALS) {
        die("access unit with more than %d NAL units", MAX_NALS);
    }
    if ((type == NAL_SPS) && (au_sps < 0)) {
        au_sps = au_nals;
    }
    if ((type == NAL_PPS) && (au_pps < 0)) {
        au_pps = au_nals;
    }
    if ((type == NAL_IDR) && (au_idr < 0)) {
        au_idr = au_nals;
    }
    if ((type == NAL_NON_IDR) && (au_non_idr < 0)) {
        au_non_idr = au_nals;
    }
    au_nals++;
}

/* The marker ends an access unit: the first one must start the stream
 * decodably (SPS, PPS, then an IDR slice). */
static void au_finish(void)
{
    if (g_fu_active) {
        die("marker inside a fragmented NAL unit");
    }
    if (au_nals == 0) {
        die("empty access unit");
    }
    g_aus++;
    if (au_idr >= 0) {
        g_keyframes++;
    } else {
        g_p_frames++;
    }
    /* Every packet of a unit shares one timestamp, and consecutive units
     * advance it (the 90 kHz clock wraps, so the delta is taken mod 2^32
     * and must stay far below half the range). */
    if (g_have_last_ts) {
        uint32_t delta = g_unit_ts - g_last_ts;
        if ((delta == 0u) || (delta > 0x80000000u)) {
            die("access unit timestamp went backwards or stalled: %u after "
                "%u (unit %lu)",
                g_unit_ts, g_last_ts, g_aus + 1u);
        }
        if (delta < g_min_ts_delta) {
            g_min_ts_delta = delta;
        }
    }
    g_last_ts = g_unit_ts;
    g_have_last_ts = 1;
    if (g_aus == 1u) {
        if ((au_sps < 0) || (au_pps < 0) || (au_idr < 0)) {
            die("first access unit lacks parameter sets or an IDR slice "
                "(sps=%d pps=%d idr=%d)",
                au_sps, au_pps, au_idr);
        }
        if (!((au_sps < au_pps) && (au_pps < au_idr))) {
            die("first access unit is not SPS, PPS, IDR in order");
        }
    }
    au_reset();
}

static void on_rtp(const uint8_t *p, size_t len)
{
    unsigned type;
    uint16_t seq;
    uint32_t ssrc;
    int marker;
    if (len < 12u) {
        die("RTP packet shorter than its header");
    }
    if ((p[0] >> 6) != 2u) {
        die("RTP version is not 2");
    }
    if (((p[0] & 0x3fu) != 0u) || ((p[1] & 0x7fu) != PT_H264)) {
        die("unexpected RTP header (padding, extension, or payload type)");
    }
    seq = (uint16_t)(((uint32_t)p[2] << 8u) | p[3]);
    ssrc = be32(p + 8);
    if (!g_have_seq) {
        if (g_have_info_seq && (seq != g_info_seq)) {
            die("first sequence %u differs from RTP-Info %u", seq, g_info_seq);
        }
        g_have_seq = 1;
    } else if (seq != (uint16_t)(g_seq + 1u)) {
        die("sequence jump: %u after %u (%lu packets)", seq, g_seq, g_packets);
    }
    g_seq = seq;
    if (g_have_ssrc && (ssrc != g_ssrc)) {
        die("SSRC changed mid-stream");
    }
    g_ssrc = ssrc;
    g_have_ssrc = 1;
    marker = (p[1] & 0x80u) != 0u;
    if (au_nals > 0) {
        /* Mid-unit packets must keep the unit's timestamp. */
        if (be32(p + 4) != g_unit_ts) {
            die("timestamp changed inside an access unit");
        }
    } else {
        g_unit_ts = be32(p + 4);
    }
    p += 12;
    len -= 12u;
    type = p[0] & 0x1fu;
    if (len == 0u) {
        die("RTP packet without payload");
    }
    if (type == NAL_FU_A) {
        if (len < 2u) {
            die("FU-A without fragment header");
        }
        if (p[1] & 0x80u) {
            if (g_fu_active) {
                die("FU-A start inside a fragment");
            }
            g_fu_active = 1;
            g_fu_type = p[1] & 0x1f;
        } else if (!g_fu_active) {
            die("FU-A continuation without a start");
        }
        if ((int)(p[1] & 0x1fu) != g_fu_type) {
            die("FU-A fragment type changed");
        }
        if (p[1] & 0x40u) {
            g_fu_active = 0;
            au_add((unsigned)g_fu_type);
        }
    } else {
        if (g_fu_active) {
            die("single NAL unit inside a fragment");
        }
        au_add(type);
    }
    if (marker) {
        au_finish();
    }
    g_packets++;
    g_bytes += len + 12u;
}

static void on_rtcp(const uint8_t *p, size_t len)
{
    if ((len < 4u) || (p[0] >> 6) != 2u) {
        die("malformed RTCP packet from the server");
    }
    if (p[1] == PT_SR) {
        if ((len != 28u) || (be32(p + 4) != g_ssrc)) {
            die("bad sender report");
        }
        g_sr++;
    }
}

static void on_stream_frame(int channel, const uint8_t *p, size_t len)
{
    if (channel == g_rtcp_channel) {
        on_rtcp(p, len);
    } else if (channel == g_rtp_channel) {
        on_rtp(p, len);
    } else {
        die("interleaved frame on unknown channel %d", channel);
    }
}

/* Splits the control connection into interleaved frames and text. */
static void feed(void)
{
    size_t off = 0;
    while (off < g_len) {
        if (g_buf[off] == '$') {
            size_t n;
            if ((g_len - off) < 4u) {
                break;
            }
            n = 4u +
                (size_t)(((uint32_t)g_buf[off + 2] << 8u) | g_buf[off + 3]);
            if ((g_len - off) < n) {
                break;
            }
            on_stream_frame(g_buf[off + 1], g_buf + off + 4u, n - 4u);
            off += n;
        } else {
            size_t n = 0;
            while (((off + n) < g_len) && (g_buf[off + n] != '$')) {
                n++;
            }
            on_text(g_buf + off, n);
            off += n;
        }
    }
    memmove(g_buf, g_buf + off, g_len - off);
    g_len -= off;
}

static void read_control(void)
{
    ssize_t n = recv(g_fd, g_buf + g_len, sizeof(g_buf) - g_len, 0);
    if (n == 0) {
        g_eof = 1;
        return;
    }
    if (n < 0) {
        die("recv on the control connection");
    }
    g_len += (size_t)n;
    feed();
}

static void read_datagram(int fd, int rtcp)
{
    static uint8_t datagram[65536];
    ssize_t n = recv(fd, datagram, sizeof(datagram), 0);
    if (n <= 0) {
        die("recv on the UDP socket");
    }
    if (rtcp) {
        on_rtcp(datagram, (size_t)n);
    } else {
        on_rtp(datagram, (size_t)n);
    }
}

/* Reads every socket until the response arrives (want_response) or the
 * deadline passes; media received meanwhile is checked as it comes. */
static void pump(int want_response, uint64_t deadline_ms)
{
    for (;;) {
        struct pollfd fds[3];
        int n = 0;
        int rc;
        int rtp_slot = -1;
        int rtcp_slot = -1;
        if (want_response && (g_resp_status >= 0)) {
            return;
        }
        if (now_ms() >= deadline_ms) {
            return;
        }
        if (g_eof) {
            die("the server closed the connection early");
        }
        fds[n].fd = g_fd;
        fds[n].events = POLLIN;
        fds[n].revents = 0;
        n++;
        if (g_rtp >= 0) {
            rtp_slot = n;
            fds[n].fd = g_rtp;
            fds[n].events = POLLIN;
            fds[n].revents = 0;
            n++;
        }
        if (g_rtcp >= 0) {
            rtcp_slot = n;
            fds[n].fd = g_rtcp;
            fds[n].events = POLLIN;
            fds[n].revents = 0;
            n++;
        }
        rc = poll(fds, (nfds_t)n, 200);
        if (rc < 0) {
            if (errno == EINTR) {
                continue;
            }
            die("poll");
        }
        if ((rtp_slot >= 0) && (fds[rtp_slot].revents != 0)) {
            read_datagram(g_rtp, 0);
        }
        if ((rtcp_slot >= 0) && (fds[rtcp_slot].revents != 0)) {
            read_datagram(g_rtcp, 1);
        }
        if (fds[0].revents != 0) {
            read_control();
            if (g_eof) {
                if (want_response) {
                    die("the server closed the connection before answering");
                }
                return; /* the caller decides whether the end is expected */
            }
        }
    }
}

/* --- requests --------------------------------------------------------------
 */

static int request(const char *method, const char *headers)
{
    char req[1024];
    int n = snprintf(req, sizeof(req), "%s %s RTSP/1.0\r\nCSeq: %u\r\n%s\r\n",
                     method, g_url, ++g_cseq, headers);
    size_t sent = 0;
    if ((n <= 0) || ((size_t)n >= sizeof(req))) {
        die("request does not fit");
    }
    g_resp_len = 0;
    g_resp_status = -1;
    g_resp[0] = '\0';
    while (sent < (size_t)n) {
        ssize_t w = send(g_fd, req + sent, (size_t)n - sent, 0);
        if (w <= 0) {
            die("send");
        }
        sent += (size_t)w;
    }
    pump(1, now_ms() + REQUEST_MS);
    if (g_resp_status < 0) {
        die("no answer to %s", method);
    }
    {
        char cseq[32];
        char expected[32];
        snprintf(expected, sizeof(expected), "%u", g_cseq);
        if ((header_value("CSeq: ", cseq, sizeof(cseq)) == NULL) ||
            (strcmp(cseq, expected) != 0)) {
            die("%s answer carries the wrong CSeq", method);
        }
    }
    return g_resp_status;
}

static void expect(int status, int wanted, const char *what)
{
    if (status != wanted) {
        die("%s answered %d, expected %d: %.200s", what, status, wanted,
            g_resp);
    }
}

/* Binds the client's UDP port pair on loopback: even RTP, odd RTCP. */
static void open_udp_pair(unsigned *port)
{
    struct sockaddr_in sa;
    struct sockaddr_in actual;
    socklen_t alen;
    int a = -1;
    int b = -1;
    for (int attempt = 0; attempt < 64; attempt++) {
        a = socket(AF_INET, SOCK_DGRAM, 0);
        if (a < 0) {
            die("socket");
        }
        memset(&sa, 0, sizeof(sa));
        sa.sin_family = AF_INET;
        sa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        alen = sizeof(actual);
        if ((bind(a, (const struct sockaddr *)&sa, sizeof(sa)) != 0) ||
            (getsockname(a, (struct sockaddr *)&actual, &alen) != 0)) {
            die("bind UDP socket");
        }
        *port = ntohs(actual.sin_port);
        if ((*port & 1u) != 0u) {
            close(a);
            a = -1;
            continue;
        }
        sa.sin_port = htons((uint16_t)(*port + 1u));
        b = socket(AF_INET, SOCK_DGRAM, 0);
        if ((b < 0) ||
            (bind(b, (const struct sockaddr *)&sa, sizeof(sa)) != 0)) {
            close(a);
            if (b >= 0) {
                close(b);
            }
            a = -1;
            continue;
        }
        g_rtp = a;
        g_rtcp = b;
        return;
    }
    die("no even UDP port pair on loopback");
}

/* Receiver report to the server's RTCP socket: what a player sends to
 * keep a UDP session alive. */
static void send_receiver_report(void)
{
    static const uint8_t rr[8] = {0x80, PT_RR, 0, 1, 0, 0, 0, 0};
    struct sockaddr_in sa;
    memset(&sa, 0, sizeof(sa));
    sa.sin_family = AF_INET;
    sa.sin_port = htons((uint16_t)g_server_rtcp_port);
    if (inet_pton(AF_INET, g_host, &sa.sin_addr) != 1) {
        die("bad server address");
    }
    if (sendto(g_rtcp, rr, sizeof(rr), 0, (const struct sockaddr *)&sa,
               sizeof(sa)) != (ssize_t)sizeof(rr)) {
        die("sendto RTCP");
    }
}

/* Streams for seconds, sending a keepalive (and, over UDP, a receiver
 * report) once a second. */
static void stream_for(unsigned seconds)
{
    char headers[96];
    uint64_t end = now_ms() + (seconds * 1000u);
    while (now_ms() < end) {
        pump(0, now_ms() + KEEPALIVE_MS);
        snprintf(headers, sizeof(headers), "Session: %s\r\n", g_session);
        expect(request("GET_PARAMETER", headers), 200, "keepalive");
        g_keepalives++;
        if (g_rtp >= 0) {
            send_receiver_report();
        }
    }
}

static void print_free_port(void)
{
    struct sockaddr_in sa;
    struct sockaddr_in actual;
    socklen_t alen = sizeof(actual);
    int fd = socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0) {
        die("socket");
    }
    memset(&sa, 0, sizeof(sa));
    sa.sin_family = AF_INET;
    sa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    if ((bind(fd, (const struct sockaddr *)&sa, sizeof(sa)) != 0) ||
        (getsockname(fd, (struct sockaddr *)&actual, &alen) != 0)) {
        die("bind for a free port");
    }
    printf("%u\n", (unsigned)ntohs(actual.sin_port));
    close(fd);
}

static void parse_url(const char *url)
{
    unsigned port = 0;
    const char *p;
    const char *slash;
    if (strncmp(url, "rtsp://", 7) != 0) {
        die("only rtsp:// URLs are supported");
    }
    p = url + 7;
    slash = strchr(p, '/');
    if ((slash == NULL) || (slash == p) ||
        ((size_t)(slash - p) >= sizeof(g_host))) {
        die("URL needs a host and a path");
    }
    memcpy(g_host, p, (size_t)(slash - p));
    g_host[slash - p] = '\0';
    port = (unsigned)strtoul(slash - 1, NULL, 10);
    {
        char *colon = strrchr(g_host, ':');
        if (colon == NULL) {
            die("URL needs an explicit port");
        }
        *colon = '\0';
        port = (unsigned)strtoul(colon + 1, NULL, 10);
    }
    if ((port == 0u) || (port > 65535u)) {
        die("bad port in URL");
    }
    g_port = port;
    if (strlen(url) >= sizeof(g_url)) {
        die("URL too long");
    }
    strcpy(g_url, url);
}

static void connect_control(void)
{
    struct sockaddr_in sa;
    struct in_addr addr;
    if (inet_pton(AF_INET, g_host, &addr) != 1) {
        die("host must be an IPv4 literal");
    }
    g_fd = socket(AF_INET, SOCK_STREAM, 0);
    if (g_fd < 0) {
        die("socket");
    }
    memset(&sa, 0, sizeof(sa));
    sa.sin_family = AF_INET;
    sa.sin_port = htons((uint16_t)g_port);
    sa.sin_addr = addr;
    if (connect(g_fd, (const struct sockaddr *)&sa, sizeof(sa)) != 0) {
        die("connect to %s:%u", g_host, g_port);
    }
    set_timeout(g_fd);
}

static void describe(int expect_describe, int wanted)
{
    int status = request("DESCRIBE", "");
    if (expect_describe) {
        printf("rtsp_probe: describe status=%d\n", status);
        exit((status == wanted) ? 0 : 1);
    }
    expect(status, 200, "DESCRIBE");
    require_header("Content-Base: ");
    require_header("Content-Type: application/sdp");
    if (strstr(g_resp, "m=video 0 RTP/AVP 96\r\n") == NULL) {
        die("SDP offers no H.264 video track");
    }
    if (strstr(g_resp, "a=rtpmap:96 H264/90000\r\n") == NULL) {
        die("SDP lacks the H.264 rtpmap");
    }
    if (strstr(g_resp, "a=control:trackID=0\r\n") == NULL) {
        die("SDP lacks the track control URL");
    }
}

/* SETUP over the chosen transport; remembers the session, the SSRC, and
 * (over UDP) the server's RTCP port. */
static void setup(int udp)
{
    char headers[256];
    char transport[256];
    char session[64];
    const char *value;
    const char *ssrc;
    unsigned port = 0;
    if (udp) {
        open_udp_pair(&port);
        snprintf(headers, sizeof(headers),
                 "Transport: RTP/AVP;unicast;client_port=%u-%u\r\n", port,
                 port + 1u);
    } else {
        snprintf(headers, sizeof(headers),
                 "Transport: RTP/AVP/TCP;unicast;interleaved=%d-%d\r\n",
                 g_rtp_channel, g_rtcp_channel);
    }
    expect(request("SETUP", headers), 200, "SETUP");
    value = header_value("Session: ", session, sizeof(session));
    if ((value == NULL) || (strchr(session, ';') == NULL)) {
        die("SETUP answer lacks a session with a timeout: %.200s", g_resp);
    }
    *strchr(session, ';') = '\0';
    snprintf(g_session, sizeof(g_session), "%s", session);
    value = header_value("Transport: ", transport, sizeof(transport));
    ssrc = (value != NULL) ? strstr(transport, ";ssrc=") : NULL;
    if (ssrc == NULL) {
        die("SETUP answer lacks the transport parameters: %.200s", g_resp);
    }
    g_ssrc = (uint32_t)strtoul(ssrc + 6, NULL, 16);
    g_have_ssrc = 1;
    if (udp) {
        int lo = 0;
        int hi = 0;
        int server_lo = 0;
        int server_hi = 0;
        if (sscanf(transport,
                   "RTP/AVP;unicast;client_port=%d-%d;server_port=%d-%d", &lo,
                   &hi, &server_lo, &server_hi) != 4) {
            die("bad UDP Transport header: %.100s", transport);
        }
        if (((unsigned)lo != port) || ((unsigned)hi != port + 1u) ||
            (server_hi != server_lo + 1) || ((server_lo & 1) != 0) ||
            (server_lo <= 0)) {
            die("UDP ports were not echoed: %.100s", transport);
        }
        g_server_rtcp_port = (unsigned)server_hi;
    } else {
        char expected[96];
        snprintf(expected, sizeof(expected),
                 "RTP/AVP/TCP;unicast;interleaved=%d-%d;", g_rtp_channel,
                 g_rtcp_channel);
        if (strncmp(transport, expected, strlen(expected)) != 0) {
            die("bad TCP Transport header: %.100s", transport);
        }
    }
}

int main(int argc, char **argv)
{
    int udp = 0;
    int wanted = -1;
    unsigned seconds = 3u;
    char headers[96];
    const char *info;
    uint64_t deadline;
    if ((argc == 2) && (strcmp(argv[1], "--free-port") == 0)) {
        print_free_port();
        return 0;
    }
    if ((argc < 2) || (argc > 5)) {
        fprintf(stderr,
                "usage: %s <rtsp-url> [tcp|udp] [seconds] "
                "[expect-describe=<code>]\n       %s --free-port\n",
                argv[0], argv[0]);
        return 2;
    }
    for (int i = 2; i < argc; i++) {
        if (strcmp(argv[i], "tcp") == 0) {
            udp = 0;
        } else if (strcmp(argv[i], "udp") == 0) {
            udp = 1;
        } else if (strncmp(argv[i], "expect-describe=", 16) == 0) {
            wanted = atoi(argv[i] + 16);
        } else {
            seconds = (unsigned)strtoul(argv[i], NULL, 10);
        }
    }
    if ((seconds == 0u) || (seconds > 600u)) {
        die("seconds must be in 1..600");
    }
    parse_url(argv[1]);
    connect_control();
    expect(request("OPTIONS", ""), 200, "OPTIONS");
    describe(wanted >= 0, wanted);
    setup(udp);
    snprintf(headers, sizeof(headers), "Session: %s\r\n", g_session);
    expect(request("PLAY", headers), 200, "PLAY");
    info = strstr(g_resp, ";seq=");
    if (info == NULL) {
        die("PLAY answer lacks RTP-Info: %.200s", g_resp);
    }
    g_info_seq = (unsigned)strtoul(info + 5, NULL, 10);
    g_have_info_seq = 1;
    au_reset();
    stream_for(seconds);
    /* The packets were checked as they arrived; media must have flowed. */
    if (g_packets == 0u) {
        die("no RTP received");
    }
    if (g_aus < 2u) {
        die("only %lu access units received", g_aus);
    }
    if ((g_keyframes == 0u) || (g_p_frames == 0u)) {
        die("expected keyframes and inter frames, got %lu and %lu", g_keyframes,
            g_p_frames);
    }
    if (g_fu_active) {
        die("the stream ended inside a fragment");
    }
    if ((seconds >= 6u) && (g_sr == 0u)) {
        die("no sender report within %u seconds", seconds);
    }
    expect(request("TEARDOWN", headers), 200, "TEARDOWN");
    /* A clean teardown: a playing client gets its BYE, then the end of
     * the connection. */
    deadline = now_ms() + 2000u;
    while (!g_eof) {
        if (now_ms() >= deadline) {
            die("the server kept the connection open after TEARDOWN");
        }
        pump(0, deadline);
    }
    printf("rtsp_probe: ok transport=%s seconds=%u packets=%lu aus=%lu "
           "keyframes=%lu inter=%lu bytes=%lu sender_reports=%lu "
           "keepalives=%lu min_ts_delta=%u\n",
           udp ? "udp" : "tcp", seconds, g_packets, g_aus, g_keyframes,
           g_p_frames, g_bytes, g_sr, g_keepalives, g_min_ts_delta);
    return 0;
}
