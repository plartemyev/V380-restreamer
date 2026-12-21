/* SPDX-License-Identifier: GPL-2.0-only */

/* RTSP server unit tests. The
 * server runs on a real loop on loopback against one synthetic camera
 * stream; the test supplies the dispatch the service module performs.
 * Covered: the request flow and its error answers, TCP interleaved and
 * UDP transports, single-track and two-track (H.264 + PCMA) sessions,
 * keyframe gating, fan-out, video backpressure and bounded audio queueing,
 * RTCP SR and BYE, request framing, and liveness. */

#include "test_util.h"
#include "v380/camera.h"
#include "v380/log.h"
#include "v380/rtsp.h"
#include "v380/sdp.h"
#include "v380/service.h"

#include <arpa/inet.h>
#include <errno.h>
#include <netinet/in.h>
#include <openssl/evp.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <time.h>
#include <unistd.h>

#define PUMP_MS 40u
/* Upper bound for anything that needs the server loop to get work done:
 * the loop runs in PUMP_MS slices until a condition holds, so a loaded
 * machine (valgrind, parallel test runs) only slows a test down. */
#define WAIT_MS 5000u
#define WAIT_SLICES (WAIT_MS / PUMP_MS)
/* Blocking reads of UDP datagrams. */
#define UDP_TIMEOUT_US 5000000u
#define TEST_CLIENTS 2
#define RESP_MAX 8192u

static v380_loop *g_loop;
static v380_rtsp_server *g_rs;
static v380_rtsp_server g_server;
static v380_camera_config g_cam_cfg;
static v380_camera g_cam;
static uint8_t g_au[256u * 1024u]; /* holds the 200 KB backlog frame */
static size_t g_au_len;

static const uint8_t sps[] = {0x67, 0x42, 0xc0, 0x0c, 0xa6};
static const uint8_t pps[] = {0x68, 0xc8, 0x42};

static uint32_t g_last_demand;
static uint32_t g_demand_calls;
static uint32_t g_touch_calls;

/* The service module is not linked here: route the RTSP events as its
 * dispatch does, record demand/touch notifications, and let a V380_LK_TIMER
 * timer end a bounded run. */
void v380_service_dispatch(v380_loop_kind kind, uint32_t id, uint32_t events)
{
    switch (kind) {
    case V380_LK_RTSP_LISTENER:
        v380_rtsp_accept(g_rs, g_loop);
        break;
    case V380_LK_RTSP_CLIENT:
        v380_rtsp_on_event(g_rs, id, g_loop, events);
        break;
    case V380_LK_RTSP_RTCP:
        v380_rtsp_on_rtcp(g_rs, id);
        break;
    case V380_LK_RTSP_TIMER:
        v380_rtsp_on_timer(g_rs, id, g_loop);
        break;
    case V380_LK_TIMER:
        v380_loop_stop(g_loop);
        break;
    default:
        break;
    }
}

static void sink_stream_demand(uint32_t camera_index, v380_stream_kind quality,
                               uint32_t demand)
{
    (void)camera_index;
    (void)quality;
    g_last_demand = demand;
    g_demand_calls++;
}

static void sink_stream_touch(uint32_t camera_index, v380_stream_kind quality)
{
    (void)camera_index;
    (void)quality;
    g_touch_calls++;
}

static const v380_rtsp_sink g_rtsp_sink = {
    .stream_demand = sink_stream_demand,
    .stream_touch = sink_stream_touch,
};

/* --- server and stream fixture -------------------------------------------- */

/* Runs the loop for about ms: pending events are served at once, the
 * timer only ends the run. */
static void pump(uint32_t ms)
{
    CHECKV(v380_loop_timer(g_loop, ms, V380_LK_TIMER, 0u, 0u) >= 0);
    CHECKV(v380_loop_run(g_loop) == 0);
}

/* One camera whose SD stream is live; with_params decides whether its
 * SPS/PPS cache is already valid, and audio whether the stream offers the
 * audio track (audio = on and a media login that succeeded). When auth_pass
 * is non-NULL, RTSP Digest authentication is enabled for the test server. */
static void server_start_full(bool with_params, bool audio,
                              const char *auth_user, const char *auth_pass)
{
    v380_server_config srv;
    v380_camera_stream *st = NULL;
    g_loop = v380_loop_new();
    CHECKV(g_loop != NULL);
    g_rs = &g_server;
    (void)memset(&srv, 0, sizeof(srv));
    CHECKV(v380_net_ip_parse("127.0.0.1", 9u, &srv.bind_addr));
    srv.rtsp_port = 0u; /* ephemeral listener port */
    if (auth_pass != NULL) {
        (void)snprintf(srv.auth_user, sizeof(srv.auth_user), "%s", auth_user);
        (void)snprintf(srv.auth_password, sizeof(srv.auth_password), "%s",
                       auth_pass);
        srv.auth_password_len = strlen(srv.auth_password);
    }
    (void)memset(&g_cam_cfg, 0, sizeof(g_cam_cfg));
    (void)memcpy(g_cam_cfg.name, "front", sizeof("front"));
    (void)memset(&g_cam, 0, sizeof(g_cam));
    g_cam.cfg = &g_cam_cfg;
    st = &g_cam.streams[V380_STREAM_SD];
    st->configured = true;
    st->state = V380_CAM_STREAMING;
    st->audio_enabled = audio;
    st->h264.valid = with_params;
    (void)memcpy(st->h264.sps, sps, sizeof(sps));
    st->h264.sps_len = sizeof(sps);
    (void)memcpy(st->h264.pps, pps, sizeof(pps));
    st->h264.pps_len = sizeof(pps);
    st->h264.profile_level_id = 0x42c00cu;
    CHECKV(v380_rtsp_init(g_rs, g_loop, &srv, &g_cam, 1u, &g_rtsp_sink) == 0);
    CHECKV(g_rs->port != 0u);
}

static void server_start(bool with_params, bool audio)
{
    server_start_full(with_params, audio, NULL, NULL);
}

static void server_stop(void)
{
    v380_rtsp_shutdown(g_rs, g_loop);
    v380_loop_free(g_loop);
    g_rs = NULL;
    g_loop = NULL;
}

/* Number of client slots in use. */
static unsigned active_slots(void)
{
    unsigned n = 0;
    for (uint32_t i = 0; i < V380_RTSP_MAX_CLIENTS; i++) {
        n += g_rs->clients[i].active ? 1u : 0u;
    }
    return n;
}

/* The one active client slot. */
static uint32_t active_slot(void)
{
    uint32_t found = V380_RTSP_MAX_CLIENTS;
    for (uint32_t i = 0; i < V380_RTSP_MAX_CLIENTS; i++) {
        if (g_rs->clients[i].active) {
            CHECK(found == V380_RTSP_MAX_CLIENTS);
            found = i;
        }
    }
    CHECK(found < V380_RTSP_MAX_CLIENTS);
    return found;
}

/* Fires the timer of a client slot by hand, as the loop would. */
static void fire_timer(uint32_t slot)
{
    v380_rtsp_client *c = &g_rs->clients[slot];
    if (c->timer >= 0) {
        v380_loop_timer_cancel(g_loop, c->timer);
        c->timer = -1;
    }
    v380_rtsp_on_timer(g_rs, slot, g_loop);
}

/* Runs the loop until the server holds exactly count clients. */
static void wait_active_count(unsigned count)
{
    for (uint32_t i = 0; (i < WAIT_SLICES) && (active_slots() != count); i++) {
        pump(PUMP_MS);
    }
    CHECKV(active_slots() == count);
}

/* Waits until the server has at least one client, and returns its slot. */
static uint32_t wait_active_slot(void)
{
    wait_active_count(1u);
    return active_slot();
}

/* Runs the loop until the client's DESCRIBE is waiting for SPS/PPS. */
static void wait_sdp_flag(uint32_t slot)
{
    for (uint32_t i = 0; (i < WAIT_SLICES) && !g_rs->clients[slot].wait_sdp;
         i++) {
        pump(PUMP_MS);
    }
}

/* Runs the loop until an interleaved frame from the client arrived. */
static void wait_interleaved(uint32_t slot)
{
    for (uint32_t i = 0;
         (i < WAIT_SLICES) && (g_rs->clients[slot].rtcp_rx == 0u); i++) {
        pump(PUMP_MS);
    }
}

/* Every chunk is back in the pool and no session is left once the server
 * has seen the connection ends. */
static void table_is_idle(void)
{
    wait_active_count(0u);
    CHECKV(g_rs->free_count == V380_RTSP_POOL_CHUNKS);
}

static size_t put_nal(uint8_t *out, const uint8_t *nal, size_t n)
{
    out[0] = 0;
    out[1] = 0;
    out[2] = 1;
    (void)memcpy(out + 3, nal, n);
    return 3 + n;
}

/* Builds an access unit: SPS and PPS when params is set, then an IDR or a
 * non-IDR slice of payload_len filler bytes. */
static void build_au(bool params, bool idr, size_t payload_len)
{
    size_t n = 0;
    if (params) {
        n += put_nal(g_au + n, sps, sizeof(sps));
        n += put_nal(g_au + n, pps, sizeof(pps));
    }
    g_au[n++] = 0;
    g_au[n++] = 0;
    g_au[n++] = 1;
    g_au[n++] = idr ? 0x65u : 0x41u;
    (void)memset(g_au + n, 0x55, payload_len);
    g_au_len = n + payload_len;
}

/* The capture stamp a test gives a unit: the wall clock in milliseconds,
 * as a camera stamps its media headers. It runs with the publish clock, so
 * the RTP timeline under test adds no lead and trails only by the test's
 * own pacing. */
static uint64_t capture_ms(void)
{
    struct timespec ts;
    if (clock_gettime(CLOCK_REALTIME, &ts) != 0) {
        return 0u; /* only on a failed clock call: a stuck capture clock */
    }
    return ((uint64_t)ts.tv_sec * 1000u) + ((uint64_t)ts.tv_nsec / 1000000u);
}

/* Publishes g_au with the capture stamp stamp_ms. */
static void publish_stamped(uint64_t stamp_ms)
{
    v380_h264_info info;
    CHECKV(v380_frame_h264_parse(g_au, g_au_len, &info) == V380_FRAME_OK);
    v380_h264_cache_update(&g_cam.streams[V380_STREAM_SD].h264, &info, g_au_len,
                           1u);
    v380_rtsp_publish(g_rs, g_loop, 0u, V380_STREAM_SD, g_au, g_au_len, &info,
                      false, stamp_ms);
}

/* Publishes g_au as the camera layer does: parsed, cached, then fanned
 * out to the subscribers. */
static void publish(void)
{
    publish_stamped(capture_ms());
}

/* One camera audio frame (M5): 480 bytes of A-law, the tested 60 ms frame,
 * with a byte pattern that lets a test follow the payload. */
static uint8_t g_audio[3u * V380_AUDIO_PACKET_BYTES];
#define AUDIO_PACKETS 3u

static void fill_audio(void)
{
    for (size_t i = 0; i < sizeof(g_audio); i++) {
        g_audio[i] = (uint8_t)(i * 7u + 1u);
    }
}

/* Publishes g_audio as the camera layer does: three 20 ms packets. */
static void publish_audio(void)
{
    v380_rtsp_publish_audio(g_rs, g_loop, 0u, V380_STREAM_SD, g_audio,
                            AUDIO_PACKETS, capture_ms());
}

/* Publishes g_audio with the capture stamp stamp_ms. */
static void publish_audio_stamped(uint64_t stamp_ms)
{
    v380_rtsp_publish_audio(g_rs, g_loop, 0u, V380_STREAM_SD, g_audio,
                            AUDIO_PACKETS, stamp_ms);
}

/* --- test client -----------------------------------------------------------
 */

typedef struct {
    int fd;
    int rtp;  /* client RTP socket of the UDP transport, or -1 */
    int rtcp; /* client RTCP socket of the UDP transport, or -1 */
    int artp;  /* the audio track's UDP RTP socket, or -1 */
    int artcp; /* the audio track's UDP RTCP socket, or -1 */
    char session[V380_RTSP_SESSION_ID_LEN + 1];
    unsigned ssrc;
    unsigned audio_ssrc;
    unsigned audio_seq; /* RTP-Info sequence of the audio track */
    bool audio_set;     /* true once the test set up trackID=1 */
    uint8_t buf[262144];
    size_t len;
    char resp[RESP_MAX];
} tclient;

static tclient g_tc[TEST_CLIENTS];

/* One parsed interleaved RTP frame. */
typedef struct {
    uint8_t channel;
    uint8_t pt;
    bool marker;
    uint16_t seq;
    uint32_t ts;
    uint32_t ssrc;
    const uint8_t *payload; /* RTP payload, after the 12-byte header */
    size_t len;
} rtp_pkt;

static uint32_t be32(const uint8_t *p)
{
    return ((uint32_t)p[0] << 24u) | ((uint32_t)p[1] << 16u) |
           ((uint32_t)p[2] << 8u) | (uint32_t)p[3];
}

static uint16_t be16(const uint8_t *p)
{
    return (uint16_t)(((uint32_t)p[0] << 8u) | (uint32_t)p[1]);
}

static uint64_t now_ms(void)
{
    struct timespec ts;
    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0) {
        return 0u;
    }
    return ((uint64_t)ts.tv_sec * 1000u) + ((uint64_t)ts.tv_nsec / 1000000u);
}

static uint64_t clock_us(clockid_t id)
{
    struct timespec ts;
    if (clock_gettime(id, &ts) != 0) {
        return 0u;
    }
    return ((uint64_t)ts.tv_sec * 1000000u) + ((uint64_t)ts.tv_nsec / 1000u);
}

/* Service clock readings around a sender report: monotonic and wall-clock
 * microseconds from just before to just after it was built. */
typedef struct {
    uint64_t mono_us[2];
    uint64_t wall_us[2];
} sr_window;

static void sr_window_open(sr_window *w)
{
    w->mono_us[0] = clock_us(CLOCK_MONOTONIC);
    w->wall_us[0] = clock_us(CLOCK_REALTIME);
}

static void sr_window_close(sr_window *w)
{
    w->wall_us[1] = clock_us(CLOCK_REALTIME);
    w->mono_us[1] = clock_us(CLOCK_MONOTONIC);
}

/* The sender report f, an interleaved RTCP SR, names one instant twice: its
 * RTP timestamp is the stream clock's reading and its NTP time the wall
 * clock, both inside window (RFC 3550 section 6.4.1). A client that syncs
 * by reports gets the same mapping from every one of them. */
static void check_sender_report(const uint8_t *f, const sr_window *w,
                                bool audio)
{
    uint32_t rtp = be32(f + 20);
    uint32_t from = audio ? v380_rtp_audio_ts_from_us(w->mono_us[0], 0u)
                          : v380_rtp_ts_from_us(w->mono_us[0]);
    uint32_t to = audio ? v380_rtp_audio_ts_from_us(w->mono_us[1], 0u)
                        : v380_rtp_ts_from_us(w->mono_us[1]);
    uint64_t unix_ms = (((uint64_t)be32(f + 12) - 2208988800u) * 1000u) +
                       (((uint64_t)be32(f + 16) * 1000u) >> 32);
    CHECKV((rtp >= from) && (rtp <= to));
    CHECKV((unix_ms + 1u >= (w->wall_us[0] / 1000u)) &&
           (unix_ms <= (w->wall_us[1] / 1000u)));
}

static void set_timeout(int fd)
{
    struct timeval tv = {.tv_sec = UDP_TIMEOUT_US / 1000000u, .tv_usec = 0};
    CHECKV(setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv)) == 0);
}

/* Opens a control connection; rcvbuf > 0 shrinks the receive buffer
 * beforehand (the smallest value Linux allows), for clients that must not
 * be able to read everything the server sends. */
static void tc_open_with_rcvbuf(tclient *tc, int rcvbuf)
{
    struct sockaddr_in sa;
    int fd = socket(AF_INET, SOCK_STREAM, 0);
    CHECKV(fd >= 0);
    if (rcvbuf > 0) {
        CHECKV(setsockopt(fd, SOL_SOCKET, SO_RCVBUF, &rcvbuf, sizeof(rcvbuf)) ==
               0);
    }
    (void)memset(&sa, 0, sizeof(sa));
    sa.sin_family = AF_INET;
    sa.sin_port = htons(g_rs->port);
    sa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    CHECKV(connect(fd, (const struct sockaddr *)&sa, sizeof(sa)) == 0);
    set_timeout(fd);
    tc->fd = fd;
    tc->rtp = -1;
    tc->rtcp = -1;
    tc->artp = -1;
    tc->artcp = -1;
    tc->len = 0;
    tc->session[0] = '\0';
    tc->ssrc = 0u;
    tc->audio_ssrc = 0u;
    tc->audio_seq = 0u;
    tc->audio_set = false;
}

static void tc_open(tclient *tc)
{
    tc_open_with_rcvbuf(tc, 0);
}

static void tc_close(tclient *tc)
{
    CHECKV(close(tc->fd) == 0);
    tc->fd = -1;
    if (tc->rtp >= 0) {
        CHECKV(close(tc->rtp) == 0);
        CHECKV(close(tc->rtcp) == 0);
        tc->rtp = -1;
        tc->rtcp = -1;
    }
    if (tc->artp >= 0) {
        CHECKV(close(tc->artp) == 0);
        CHECKV(close(tc->artcp) == 0);
        tc->artp = -1;
        tc->artcp = -1;
    }
    pump(PUMP_MS); /* the server observes the EOF */
}

/* True once the server closed the connection and nothing is pending. */
static bool tc_at_eof(tclient *tc)
{
    char byte;
    for (uint32_t i = 0; i < WAIT_SLICES; i++) {
        ssize_t n = recv(tc->fd, &byte, 1u, MSG_DONTWAIT);
        if (n > 0) {
            return false; /* data is still pending */
        }
        if (n == 0) {
            return true;
        }
        pump(PUMP_MS);
    }
    return false;
}

/* True when no response bytes arrived. */
static bool tc_nothing_pending(tclient *tc)
{
    char byte;
    errno = 0;
    return (recv(tc->fd, &byte, 1u, MSG_DONTWAIT) < 0) && (errno == EAGAIN);
}

/* Collects what the server sent on the control connection. */
static void tc_collect(tclient *tc)
{
    for (;;) {
        ssize_t n;
        if (tc->len == sizeof(tc->buf)) {
            return;
        }
        n = recv(tc->fd, tc->buf + tc->len, sizeof(tc->buf) - tc->len,
                 MSG_DONTWAIT);
        if (n <= 0) {
            return;
        }
        tc->len += (size_t)n;
    }
}

/* Drops every complete interleaved frame from the client buffer. */
static void tc_drop_frames(tclient *tc)
{
    size_t off = 0;
    tc_collect(tc);
    while ((tc->len - off) >= V380_RTP_INTERLEAVED_HEADER) {
        size_t total = V380_RTP_INTERLEAVED_HEADER +
                       (size_t)v380_rtp_frame_len(tc->buf + off);
        if (total > (tc->len - off)) {
            break;
        }
        off += total;
    }
    (void)memmove(tc->buf, tc->buf + off, tc->len - off);
    tc->len -= off;
}

/* Reads one response into tc->resp; returns the status code or -1 when
 * none arrives. Bytes that follow the response stay in tc->buf. */
/* Reads one response into tc->resp, running the server in slices while
 * nothing arrives; returns the status code, or -1 when nothing complete
 * came within timeout_ms. Bytes that follow the response stay in
 * tc->buf. */
static int read_response(tclient *tc, uint32_t timeout_ms)
{
    char *out = tc->resp;
    size_t have = 0;
    size_t head_len = 0;
    unsigned long body_len = 0;
    uint64_t deadline = now_ms() + timeout_ms;
    for (;;) {
        while ((tc->len > 0u) && (have < sizeof(tc->resp) - 1u)) {
            size_t take = sizeof(tc->resp) - 1u - have;
            if (take > tc->len) {
                take = tc->len;
            }
            (void)memcpy(out + have, tc->buf, take);
            have += take;
            (void)memmove(tc->buf, tc->buf + take, tc->len - take);
            tc->len -= take;
        }
        out[have] = '\0';
        if (head_len == 0u) {
            const char *end = strstr(out, "\r\n\r\n");
            const char *cl = strstr(out, "\r\nContent-Length: ");
            if (end != NULL) {
                head_len = (size_t)(end - out) + 4u;
                if (cl != NULL) {
                    body_len = strtoul(cl + 18, NULL, 10);
                }
            }
        }
        if ((head_len > 0u) && (have >= head_len + body_len)) {
            size_t extra = have - head_len - body_len;
            (void)memmove(tc->buf, out + head_len + body_len, extra);
            tc->len = extra;
            out[head_len + body_len] = '\0';
            return atoi(out + 9);
        }
        if (have == sizeof(tc->resp) - 1u) {
            return -1;
        }
        {
            ssize_t n = recv(tc->fd, out + have, sizeof(tc->resp) - 1u - have,
                             MSG_DONTWAIT);
            if (n > 0) {
                have += (size_t)n;
                continue;
            }
            if (n == 0) {
                return -1; /* the server closed the connection */
            }
        }
        if (now_ms() >= deadline) {
            return -1;
        }
        pump(PUMP_MS);
    }
}

/* Sends raw bytes without waiting for anything. */
static void tc_send(tclient *tc, const void *data, size_t len)
{
    const uint8_t *bytes = data;
    size_t sent = 0;
    while (sent < len) {
        ssize_t n = send(tc->fd, bytes + sent, len - sent, 0);
        CHECKV(n > 0);
        sent += (size_t)n;
    }
}

/* Sends raw bytes and waits for one response (its status code). */
static int tc_exchange(tclient *tc, const void *data, size_t len)
{
    tc_send(tc, data, len);
    return read_response(tc, WAIT_MS);
}

static int tc_request(tclient *tc, const char *req)
{
    return tc_exchange(tc, req, strlen(req));
}

/* First occurrence of text in a binary buffer, or NULL. The receive buffer
 * holds interleaved media (which may contain NUL bytes), so strstr is not
 * usable there. */
static const uint8_t *find_bytes(const uint8_t *buf, size_t len,
                                 const char *text)
{
    size_t n = strlen(text);
    for (size_t i = 0; (i + n) <= len; i++) {
        if (memcmp(buf + i, text, n) == 0) {
            return buf + i;
        }
    }
    return NULL;
}

/* Value of a response header line into out, or NULL when absent. */
static const char *header_value(const tclient *tc, const char *name, char *out,
                                size_t cap)
{
    const char *p = strstr(tc->resp, name);
    size_t n;
    if (p == NULL) {
        return NULL;
    }
    p += strlen(name);
    n = strcspn(p, "\r\n");
    if (n >= cap) {
        return NULL;
    }
    (void)memcpy(out, p, n);
    out[n] = '\0';
    return out;
}

/* Saves the session id of the response's Session header ("<id>;timeout="). */
static void remember_session(tclient *tc)
{
    char line[64];
    const char *value = header_value(tc, "Session: ", line, sizeof(line));
    size_t n;
    CHECKV(value != NULL);
    n = strcspn(value, ";");
    CHECKV(n == V380_RTSP_SESSION_ID_LEN);
    (void)memcpy(tc->session, value, n);
    tc->session[n] = '\0';
    CHECKV(strstr(value, ";timeout=60") == value + n);
}

/* Parses the interleaved RTP frame at *off and advances past it, whatever
 * its payload type. */
static void get_any_frame(const tclient *tc, size_t *off, rtp_pkt *p)
{
    const uint8_t *f = tc->buf + *off;
    size_t len = (size_t)v380_rtp_frame_len(f);
    CHECKV(tc->len - *off >= V380_RTP_INTERLEAVED_HEADER + len);
    CHECKV((f[0] == V380_RTP_MAGIC) && (len >= V380_RTP_HEADER_LEN));
    CHECKV((f[4] == 0x80u) && ((f[4] & 0x0fu) == 0u));
    p->channel = v380_rtp_frame_channel(f);
    p->pt = f[5] & 0x7fu;
    p->marker = (f[5] & 0x80u) != 0u;
    p->seq = be16(f + 6);
    p->ts = be32(f + 8);
    p->ssrc = be32(f + 12);
    p->payload = f + V380_RTP_INTERLEAVED_HEADER + V380_RTP_HEADER_LEN;
    p->len = len - V380_RTP_HEADER_LEN;
    *off += V380_RTP_INTERLEAVED_HEADER + len;
}

/* Parses the next interleaved frame, which must carry H.264. */
static void get_frame(const tclient *tc, size_t *off, rtp_pkt *p)
{
    get_any_frame(tc, off, p);
    CHECKV(p->pt == V380_RTP_PT_H264);
}

/* Binds a UDP port pair on loopback for one track: even RTP, odd RTCP. */
static void open_udp_pair_sockets(int *rtp, int *rtcp, uint16_t *port)
{
    struct sockaddr_in sa;
    struct sockaddr_in actual;
    socklen_t alen;
    for (int attempt = 0; attempt < 64; attempt++) {
        int a = socket(AF_INET, SOCK_DGRAM, 0);
        int b = -1;
        CHECKV(a >= 0);
        (void)memset(&sa, 0, sizeof(sa));
        sa.sin_family = AF_INET;
        sa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        CHECKV(bind(a, (const struct sockaddr *)&sa, sizeof(sa)) == 0);
        alen = sizeof(actual);
        CHECKV(getsockname(a, (struct sockaddr *)&actual, &alen) == 0);
        *port = ntohs(actual.sin_port);
        if ((*port & 1u) != 0u) {
            CHECKV(close(a) == 0);
            continue;
        }
        sa.sin_port = htons((uint16_t)(*port + 1u));
        b = socket(AF_INET, SOCK_DGRAM, 0);
        CHECKV(b >= 0);
        if (bind(b, (const struct sockaddr *)&sa, sizeof(sa)) != 0) {
            CHECKV(close(a) == 0);
            CHECKV(close(b) == 0);
            continue;
        }
        set_timeout(a);
        set_timeout(b);
        *rtp = a;
        *rtcp = b;
        return;
    }
    CHECKV(0 && "no even UDP port pair");
}

/* Binds the client's UDP port pair for the video track. */
static void tc_open_udp(tclient *tc, uint16_t *port)
{
    open_udp_pair_sockets(&tc->rtp, &tc->rtcp, port);
}

/* DESCRIBE and SETUP of the video track over TCP on channels a-b. */
static void setup_video_tcp(tclient *tc, unsigned a, unsigned b)
{
    char req[512];
    char transport[96];
    snprintf(
        req, sizeof(req),
        "DESCRIBE rtsp://127.0.0.1:%u/cam/front/sd RTSP/1.0\r\nCSeq: 1\r\n\r\n",
        (unsigned)g_rs->port);
    CHECKV(tc_request(tc, req) == 200);
    snprintf(
        req, sizeof(req),
        "SETUP rtsp://127.0.0.1:%u/cam/front/sd/trackID=0 RTSP/1.0\r\n"
        "CSeq: 2\r\nTransport: RTP/AVP/TCP;unicast;interleaved=%u-%u\r\n\r\n",
        (unsigned)g_rs->port, a, b);
    CHECKV(tc_request(tc, req) == 200);
    remember_session(tc);
    CHECKV(header_value(tc, "Transport: ", transport, sizeof(transport)) !=
           NULL);
    snprintf(req, sizeof(req), "RTP/AVP/TCP;unicast;interleaved=%u-%u;", a, b);
    CHECKV(strstr(transport, req) == transport);
    CHECKV(sscanf(transport + strlen(req), "ssrc=%x", &tc->ssrc) == 1);
}

/* SETs up the audio track over TCP on channels a-b. Returns the status
 * code; a success records the track's SSRC. */
static int setup_audio_tcp(tclient *tc, unsigned a, unsigned b)
{
    char req[512];
    char transport[96];
    int status = 0;
    snprintf(req, sizeof(req),
             "SETUP rtsp://127.0.0.1:%u/cam/front/sd/trackID=1 RTSP/1.0\r\n"
             "CSeq: 20\r\nSession: %s\r\n"
             "Transport: RTP/AVP/TCP;unicast;interleaved=%u-%u\r\n\r\n",
             (unsigned)g_rs->port, tc->session, a, b);
    status = tc_request(tc, req);
    if (status != 200) {
        return status;
    }
    snprintf(req, sizeof(req), "RTP/AVP/TCP;unicast;interleaved=%u-%u;", a, b);
    CHECK(header_value(tc, "Transport: ", transport, sizeof(transport)) !=
          NULL);
    CHECK(strstr(transport, req) == transport);
    CHECK(sscanf(transport + strlen(req), "ssrc=%x", &tc->audio_ssrc) == 1);
    tc->audio_set = true;
    return status;
}

/* SETUP of the video track over UDP on a fresh client port pair. */
static void setup_video_udp(tclient *tc, unsigned *server_port)
{
    char req[512];
    char transport[160];
    unsigned lo = 0;
    unsigned hi = 0;
    unsigned slo = 0;
    unsigned shi = 0;
    uint16_t port = 0;
    tc_open_udp(tc, &port);
    snprintf(req, sizeof(req),
             "SETUP rtsp://127.0.0.1:%u/cam/front/sd RTSP/1.0\r\nCSeq: 2\r\n"
             "Transport: RTP/AVP;unicast;client_port=%u-%u\r\n\r\n",
             (unsigned)g_rs->port, (unsigned)port, (unsigned)port + 1u);
    CHECKV(tc_request(tc, req) == 200);
    remember_session(tc);
    CHECKV(header_value(tc, "Transport: ", transport, sizeof(transport)) !=
           NULL);
    CHECKV(sscanf(transport,
                  "RTP/AVP;unicast;client_port=%u-%u;server_port=%u-%u;ssrc=%x",
                  &lo, &hi, &slo, &shi, &tc->ssrc) == 5);
    CHECKV((lo == (unsigned)port) && (hi == (unsigned)port + 1u));
    CHECKV((shi == slo + 1u) && (slo != 0u) && ((slo & 1u) == 0u));
    *server_port = slo;
}

/* SETs up the audio track over UDP on a fresh client port pair; *server_port
 * receives the server's RTP port for it. */
static void setup_audio_udp(tclient *tc, unsigned *server_port)
{
    char req[512];
    char transport[160];
    unsigned lo = 0;
    unsigned hi = 0;
    unsigned slo = 0;
    unsigned shi = 0;
    uint16_t port = 0;
    open_udp_pair_sockets(&tc->artp, &tc->artcp, &port);
    snprintf(req, sizeof(req),
             "SETUP rtsp://127.0.0.1:%u/cam/front/sd/trackID=1 RTSP/1.0\r\n"
             "CSeq: 20\r\nSession: %s\r\n"
             "Transport: RTP/AVP;unicast;client_port=%u-%u\r\n\r\n",
             (unsigned)g_rs->port, tc->session, (unsigned)port,
             (unsigned)port + 1u);
    CHECKV(tc_request(tc, req) == 200);
    CHECKV(header_value(tc, "Transport: ", transport, sizeof(transport)) !=
           NULL);
    CHECKV(sscanf(transport,
                  "RTP/AVP;unicast;client_port=%u-%u;server_port=%u-%u;ssrc=%x",
                  &lo, &hi, &slo, &shi, &tc->audio_ssrc) == 5);
    CHECKV((lo == (unsigned)port) && (hi == (unsigned)port + 1u));
    CHECKV((shi == slo + 1u) && (slo != 0u) && ((slo & 1u) == 0u));
    *server_port = slo;
    tc->audio_set = true;
}

/* PLAY for the whole session and its RTP-Info (RFC 2326 section 12.33):
 * the return value is the video sequence number, and the audio track's
 * entry follows the video one when the client set it up. */
static unsigned play_session(tclient *tc)
{
    char req[512];
    const char *ri;
    snprintf(req, sizeof(req),
             "PLAY rtsp://127.0.0.1:%u/cam/front/sd RTSP/1.0\r\nCSeq: 3\r\n"
             "Session: %s\r\n\r\n",
             (unsigned)g_rs->port, tc->session);
    CHECK(tc_request(tc, req) == 200);
    snprintf(req, sizeof(req),
             "RTP-Info: url=rtsp://127.0.0.1:%u/cam/front/"
             "sd/trackID=0;seq=",
             (unsigned)g_rs->port);
    ri = strstr(tc->resp, req);
    CHECK(ri != NULL);
    CHECK(strstr(tc->resp, "\r\nRange: npt=now-\r\n") != NULL);
    ri += strlen(req);
    if (tc->audio_set) {
        const char *audio = strstr(ri, ",url=rtsp://127.0.0.1:");
        snprintf(req, sizeof(req),
                 ",url=rtsp://127.0.0.1:%u/cam/front/sd/trackID=1;seq=",
                 (unsigned)g_rs->port);
        CHECK((audio != NULL) && (strncmp(audio, req, strlen(req)) == 0));
        tc->audio_seq = (unsigned)strtoul(audio + strlen(req), NULL, 10);
    } else {
        CHECK(strstr(ri, "trackID=1") == NULL);
    }
    return (unsigned)strtoul(ri, NULL, 10);
}

/* DESCRIBE, SETUP over TCP on channels a-b, and PLAY. Returns the
 * sequence number that RTP-Info announces for the first packet. */
static unsigned play_tcp(tclient *tc, unsigned a, unsigned b)
{
    setup_video_tcp(tc, a, b);
    return play_session(tc);
}

/* Drops any interleaved frames still buffered, then TEARDOWN. */
static void teardown(tclient *tc, unsigned cseq)
{
    char req[512];
    tc_drop_frames(tc);
    snprintf(
        req, sizeof(req),
        "TEARDOWN rtsp://127.0.0.1:%u/cam/front/sd RTSP/1.0\r\nCSeq: %u\r\n"
        "Session: %s\r\n\r\n",
        (unsigned)g_rs->port, cseq, tc->session);
    CHECKV(tc_request(tc, req) == 200);
}

/* SETUP over UDP and PLAY. Returns the RTP-Info sequence; *server_port
 * receives the server's RTP port. */
static unsigned play_udp(tclient *tc, unsigned *server_port)
{
    setup_video_udp(tc, server_port);
    return play_session(tc);
}

/* The RTCP frame at *off: channel, payload type, sender SSRC, and byte length. */
static void get_rtcp(const tclient *tc, size_t *off, uint8_t *channel,
                     uint8_t *type, uint32_t *ssrc, size_t *rlen)
{
    const uint8_t *f = tc->buf + *off;
    size_t len = (size_t)v380_rtp_frame_len(f);
    CHECKV(tc->len - *off >= V380_RTP_INTERLEAVED_HEADER + len);
    CHECKV((f[0] == V380_RTP_MAGIC) && (len >= 8u) &&
           ((f[4] & 0xc0u) == 0x80u));
    *channel = v380_rtp_frame_channel(f);
    *type = f[5];
    *ssrc = be32(f + 8);
    *rlen = len;
    *off += V380_RTP_INTERLEAVED_HEADER + len;
}

/* Reads one UDP datagram into buf; false on timeout. */
static bool udp_read(int fd, uint8_t *buf, size_t cap, size_t *len)
{
    ssize_t n = recv(fd, buf, cap, 0);
    if (n <= 0) {
        return false;
    }
    *len = (size_t)n;
    return true;
}

/* --- tests ------------------------------------------------------------------
 */

static int request_flow(void)
{
    tclient *tc = &g_tc[0];
    char req[512];
    server_start(true, false);
    tc_open(tc);
    CHECK(tc_request(tc, "OPTIONS * RTSP/1.0\r\nCSeq: 7\r\n\r\n") == 200);
    CHECK(strstr(tc->resp, "CSeq: 7\r\n") != NULL);
    CHECK(strstr(tc->resp, "Public: OPTIONS, DESCRIBE, SETUP, PLAY") != NULL);
    snprintf(
        req, sizeof(req),
        "DESCRIBE rtsp://127.0.0.1:%u/cam/front/sd RTSP/1.0\r\nCSeq: 8\r\n\r\n",
        (unsigned)g_rs->port);
    CHECK(tc_request(tc, req) == 200);
    CHECK(strstr(tc->resp, "Content-Type: application/sdp\r\n") != NULL);
    snprintf(req, sizeof(req),
             "Content-Base: rtsp://127.0.0.1:%u/cam/front/sd/\r\n",
             (unsigned)g_rs->port);
    CHECK(strstr(tc->resp, req) != NULL);
    CHECK(strstr(tc->resp, "sprop-parameter-sets=Z0LADKY=,aMhC") != NULL);
    CHECK(strstr(tc->resp, "profile-level-id=42c00c") != NULL);
    CHECK(strstr(tc->resp, "a=control:trackID=0\r\n") != NULL);
    CHECK(strstr(tc->resp, "m=audio") == NULL);
    /* A path-only target gets the server side of the connection. */
    CHECK(tc_request(
              tc, "DESCRIBE /cam/front/sd RTSP/1.0\r\nCSeq: 9\r\n\r\n") == 200);
    snprintf(req, sizeof(req),
             "Content-Base: rtsp://127.0.0.1:%u/cam/front/sd/",
             (unsigned)g_rs->port);
    CHECK(strstr(tc->resp, req) != NULL);
    /* Streams this server does not have. */
    CHECK(
        tc_request(tc, "DESCRIBE /cam/front/hd RTSP/1.0\r\nCSeq: 10\r\n\r\n") ==
        404);
    CHECK(tc_request(
              tc, "DESCRIBE /cam/nope/sd RTSP/1.0\r\nCSeq: 11\r\n\r\n") == 404);
    /* Keepalives need no session of their own. */
    CHECK(tc_request(tc, "GET_PARAMETER * RTSP/1.0\r\nCSeq: 12\r\n\r\n") ==
          200);
    CHECK(tc_request(tc, "SET_PARAMETER * RTSP/1.0\r\nCSeq: 13\r\n\r\n") ==
          200);
    /* An empty camera name is not a stream (and must not assert). */
    CHECK(tc_request(tc, "DESCRIBE /cam/ RTSP/1.0\r\nCSeq: 14\r\n\r\n") == 404);
    /* TEARDOWN without a session still ends the connection. */
    CHECK(tc_request(tc, "TEARDOWN * RTSP/1.0\r\nCSeq: 15\r\n\r\n") == 200);
    CHECK(tc_at_eof(tc));
    tc_close(tc);
    table_is_idle();
    server_stop();
    return 0;
}

static int error_answers(void)
{
    tclient *tc = &g_tc[0];
    char req[512];
    server_start(true, false);
    tc_open(tc);
    CHECK(tc_request(tc, "FOO * RTSP/1.0\r\nCSeq: 1\r\n\r\n") == 405);
    CHECK(strstr(tc->resp, "Allow: OPTIONS, DESCRIBE, SETUP, PLAY") != NULL);
    CHECK(tc_request(tc, "PAUSE * RTSP/1.0\r\nCSeq: 2\r\n\r\n") == 405);
    CHECK(tc_request(tc, "PLAY * RTSP/1.0\r\nCSeq: 3\r\n\r\n") == 455);
    /* This stream has audio off, so trackID=1 does not exist. */
    CHECK(tc_request(
              tc,
              "SETUP /cam/front/sd/trackID=1 RTSP/1.0\r\nCSeq: 4\r\n"
              "Transport: RTP/AVP/TCP;unicast;interleaved=0-1\r\n\r\n") == 404);
    /* A session id that is not this connection's. */
    CHECK(tc_request(
              tc,
              "SETUP /cam/front/sd RTSP/1.0\r\nCSeq: 5\r\n"
              "Session: nope\r\n"
              "Transport: RTP/AVP/TCP;unicast;interleaved=0-1\r\n\r\n") == 454);
    /* Multicast is not served, and the connection survives the answer. */
    CHECK(tc_request(tc, "SETUP /cam/front/sd RTSP/1.0\r\nCSeq: 6\r\n"
                         "Transport: RTP/AVP;multicast\r\n\r\n") == 461);
    CHECK(tc_request(
              tc,
              "SETUP /cam/front/sd RTSP/1.0\r\nCSeq: 7\r\n"
              "Transport: RTP/AVP/TCP;unicast;interleaved=0-1\r\n\r\n") == 200);
    remember_session(tc);
    /* The Session header is validated for every method, not only PLAY. */
    CHECK(tc_request(
              tc, "OPTIONS * RTSP/1.0\r\nCSeq: 8\r\nSession: nope\r\n\r\n") ==
          454);
    snprintf(req, sizeof(req),
             "GET_PARAMETER * RTSP/1.0\r\nCSeq: 9\r\nSession: %s\r\n\r\n",
             tc->session);
    CHECK(tc_request(tc, req) == 200);
    CHECK(tc_request(tc,
                     "GET_PARAMETER * RTSP/1.0\r\nCSeq: 10\r\n"
                     "Session: nope\r\n\r\n") == 454);
    CHECK(tc_request(tc,
                     "PLAY * RTSP/1.0\r\nCSeq: 11\r\n"
                     "Session: nope\r\n\r\n") == 454);
    teardown(tc, 12u);
    CHECK(tc_at_eof(tc));
    tc_close(tc);
    /* Malformed input gets a 400 and the connection is dropped. */
    tc_open(tc);
    CHECK(tc_request(tc, "OPTIONS * RTSP/1.0\r\n\r\n") == 400); /* no CSeq */
    CHECK(tc_at_eof(tc));
    tc_close(tc);
    tc_open(tc);
    CHECK(tc_request(tc, "garbage\r\n\r\n") == 400);
    CHECK(tc_at_eof(tc));
    tc_close(tc);
    table_is_idle();
    server_stop();
    return 0;
}

static int tcp_play_and_rtcp(void)
{
    tclient *tc = &g_tc[0];
    unsigned first = 0;
    rtp_pkt p;
    size_t off = 0;
    uint32_t slot;
    size_t octets;
    sr_window window;
    server_start(true, false);
    tc_open(tc);
    first = play_tcp(tc, 2u, 3u); /* not the default channels */
    slot = active_slot();
    CHECK(g_rs->clients[slot].state == V380_RTSP_CS_PLAYING);
    /* Keyframe gating: nothing is sent before a keyframe. */
    build_au(false, false, 40u);
    publish();
    tc_collect(tc);
    CHECK(tc->len == 0u);
    CHECK(g_rs->clients[slot].track[V380_RTSP_TRACK_VIDEO].dropped ==
          0u); /* waiting is not a drop */
    /* A keyframe with its own parameter sets: three packets on the RTP
     * channel sharing one timestamp, the marker on the last of them. */
    build_au(true, true, 140u);
    octets = g_au_len;
    publish();
    tc_collect(tc);
    get_frame(tc, &off, &p);
    CHECK((p.channel == 2u) && (p.seq == (uint16_t)first) &&
          (p.ssrc == tc->ssrc) && (p.ts != 0u) && !p.marker);
    CHECK((p.len == sizeof(sps)) && (memcmp(p.payload, sps, sizeof(sps)) == 0));
    get_frame(tc, &off, &p);
    CHECK((p.len == sizeof(pps)) && (p.seq == (uint16_t)(first + 1u)) &&
          (memcmp(p.payload, pps, sizeof(pps)) == 0) && !p.marker);
    get_frame(tc, &off, &p);
    CHECK((p.len == 141u) && (p.seq == (uint16_t)(first + 2u)) && p.marker &&
          (p.payload[0] == 0x65u));
    CHECK(off == tc->len);
    tc_drop_frames(tc);
    /* A non-keyframe continues the sequence. */
    build_au(false, false, 80u);
    octets += g_au_len;
    publish();
    tc_collect(tc);
    off = 0;
    get_frame(tc, &off, &p);
    CHECK((p.channel == 2u) && (p.seq == (uint16_t)(first + 3u)) &&
          (p.len == 81u) && p.marker && (off == tc->len));
    tc_drop_frames(tc);
    /* The sender report is due five seconds after PLAY: RTCP on channel 3
     * with the session's SSRC and the queue counters. */
    g_rs->clients[slot].sr_due_ms -= V380_RTSP_SR_INTERVAL_MS;
    sr_window_open(&window);
    fire_timer(slot);
    sr_window_close(&window);
    tc_collect(tc);
    off = 0;
    CHECK(tc->len == V380_RTP_INTERLEAVED_HEADER + V380_RTCP_SR_BYTES);
    CHECK((tc->buf[0] == V380_RTP_MAGIC) &&
          (v380_rtp_frame_channel(tc->buf) == 3u));
    CHECK((tc->buf[4] == 0x80u) && (tc->buf[5] == V380_RTCP_PT_SR) &&
          (be16(tc->buf + 6) == V380_RTCP_SR_WORDS));
    CHECK(be32(tc->buf + 8) == tc->ssrc);
    CHECK(be32(tc->buf + 24) == 4u); /* four RTP packets were queued */
    CHECK(be32(tc->buf + 28) == octets);
    /* Its RTP timestamp is the video clock when it was built, not that of
     * the last packet queued a while ago. */
    check_sender_report(tc->buf, &window, false);
    teardown(tc, 40u);
    /* A playing client gets its RTCP BYE, then the end of the connection. */
    tc_collect(tc);
    CHECK(tc->len == V380_RTP_INTERLEAVED_HEADER + V380_RTCP_BYE_BYTES);
    CHECK((tc->buf[0] == V380_RTP_MAGIC) &&
          (v380_rtp_frame_channel(tc->buf) == 3u) &&
          (tc->buf[5] == V380_RTCP_PT_BYE) && (be32(tc->buf + 8) == tc->ssrc));
    tc->len = 0u;
    CHECK(tc_at_eof(tc));
    tc_close(tc);
    table_is_idle();
    server_stop();
    return 0;
}

/* A keyframe without parameter sets of its own is preceded by the cached
 * SPS and PPS. */
static int keyframe_gets_cached_params(void)
{
    tclient *tc = &g_tc[0];
    unsigned first = 0;
    rtp_pkt p;
    size_t off = 0;
    server_start(true, false);
    tc_open(tc);
    first = play_tcp(tc, 0u, 1u);
    build_au(false, true, 10u); /* an IDR only */
    publish();
    tc_collect(tc);
    CHECK(tc->len > 0u);
    get_frame(tc, &off, &p);
    CHECK((p.seq == (uint16_t)first) && (p.channel == 0u) &&
          (p.len == sizeof(sps)) && (p.payload[0] == 0x67u));
    get_frame(tc, &off, &p);
    CHECK((p.len == sizeof(pps)) && (p.payload[0] == 0x68u));
    get_frame(tc, &off, &p);
    CHECK((p.payload[0] == 0x65u) && p.marker);
    CHECK(off == tc->len);
    teardown(tc, 20u);
    tc_close(tc);
    table_is_idle();
    server_stop();
    return 0;
}

/* Two clients receive the same access unit with sequence numbers and
 * SSRCs of their own, and one leaving does not disturb the other. */
static int two_clients(void)
{
    tclient *a = &g_tc[0];
    tclient *b = &g_tc[1];
    unsigned seq_a = 0;
    unsigned seq_b = 0;
    size_t fa = 0;
    size_t fb = 0;
    unsigned packets = 0;
    server_start(true, false);
    tc_open(a);
    tc_open(b);
    seq_a = play_tcp(a, 0u, 1u);
    seq_b = play_tcp(b, 0u, 1u);
    CHECK(a->ssrc != b->ssrc);
    build_au(true, true, 3000u); /* the IDR needs three FU-A fragments */
    publish();
    tc_collect(a);
    tc_collect(b);
    CHECK((a->len > 0u) && (a->len == b->len));
    while ((fa < a->len) && (fb < b->len)) {
        rtp_pkt pa;
        rtp_pkt pb;
        get_frame(a, &fa, &pa);
        get_frame(b, &fb, &pb);
        CHECK((pa.seq == (uint16_t)(seq_a + packets)) &&
              (pb.seq == (uint16_t)(seq_b + packets)));
        CHECK((pa.ssrc == a->ssrc) && (pb.ssrc == b->ssrc));
        CHECK((pa.ts == pb.ts) && (pa.channel == pb.channel) &&
              (pa.marker == pb.marker) && (pa.len == pb.len) &&
              (memcmp(pa.payload, pb.payload, pa.len) == 0));
        packets++;
    }
    CHECK((packets == 5u) && (fa == a->len) && (fb == b->len));
    CHECK(g_rs->free_count == V380_RTSP_POOL_CHUNKS);
    teardown(a, 30u);
    CHECK(tc_at_eof(a));
    tc_close(a);
    build_au(false, false, 30u);
    publish();
    tc_collect(b);
    CHECK(b->len > 0u);
    teardown(b, 31u);
    tc_close(b);
    table_is_idle();
    server_stop();
    return 0;
}

static int udp_transport(void)
{
    tclient *tc = &g_tc[0];
    unsigned first = 0;
    unsigned server_port = 0;
    uint32_t slot;
    static uint8_t datagram[2048];
    size_t len = 0;
    struct sockaddr_in sa;
    static const uint8_t rr[8] = {0x80, 201, 0, 1, 0, 0, 0, 0};
    server_start(true, false);
    tc_open(tc);
    first = play_udp(tc, &server_port);
    slot = active_slot();
    CHECK(g_rs->clients[slot].transport == V380_RTSP_TR_UDP);
    build_au(true, true, 120u);
    publish();
    CHECK(udp_read(tc->rtp, datagram, sizeof(datagram), &len));
    CHECK((datagram[0] == 0x80u) && (datagram[1] == V380_RTP_PT_H264));
    CHECK(be16(datagram + 2) == (uint16_t)first);
    CHECK(be32(datagram + 8) == tc->ssrc);
    CHECK((len == V380_RTP_HEADER_LEN + sizeof(sps)) &&
          (memcmp(datagram + V380_RTP_HEADER_LEN, sps, sizeof(sps)) == 0));
    tc_collect(tc);
    CHECK(tc->len == 0u); /* media does not use the control connection */
    /* A receiver report reaches the server's RTCP socket and is counted. */
    (void)memset(&sa, 0, sizeof(sa));
    sa.sin_family = AF_INET;
    sa.sin_port = htons((uint16_t)(server_port + 1u));
    sa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    CHECK(sendto(tc->rtcp, rr, sizeof(rr), 0, (const struct sockaddr *)&sa,
                 sizeof(sa)) == (ssize_t)sizeof(rr));
    wait_interleaved(slot);
    CHECK(g_rs->clients[slot].rtcp_rx == 1u);
    /* The sender report travels over the client's RTCP socket. */
    g_rs->clients[slot].sr_due_ms -= V380_RTSP_SR_INTERVAL_MS;
    fire_timer(slot);
    CHECK(udp_read(tc->rtcp, datagram, sizeof(datagram), &len));
    CHECK((len == V380_RTCP_SR_BYTES) && (datagram[1] == V380_RTCP_PT_SR) &&
          (be32(datagram + 4) == tc->ssrc));
    teardown(tc, 50u);
    CHECK(tc_at_eof(tc));
    tc_close(tc);
    table_is_idle();
    server_stop();
    return 0;
}

/* A failed UDP re-SETUP (for example when the UDP bind fails) clears set_up:
 * the track must not claim sockets it no longer has. */
static int udp_resetup_failure_clears_track(void)
{
    tclient *tc = &g_tc[0];
    unsigned server_port = 0;
    uint32_t slot;
    v380_ip_addr saved_bind;
    struct sockaddr_in ca;
    socklen_t calen = sizeof(ca);
    char req[512];
    server_start(true, false);
    tc_open(tc);
    setup_video_udp(tc, &server_port);
    slot = active_slot();
    CHECK(g_rs->clients[slot].track[V380_RTSP_TRACK_VIDEO].set_up);
    CHECK(getsockname(tc->rtp, (struct sockaddr *)&ca, &calen) == 0);
    /* An address that cannot be bound makes open_udp fail. */
    saved_bind = g_rs->bind_addr;
    CHECK(v380_net_ip_parse("192.0.2.1", 9u, &g_rs->bind_addr));
    (void)snprintf(
        req, sizeof(req),
        "SETUP rtsp://127.0.0.1:%u/cam/front/sd RTSP/1.0\r\nCSeq: 4\r\n"
        "Session: %s\r\nTransport: RTP/AVP;unicast;client_port=%u-%u\r\n\r\n",
        (unsigned)g_rs->port, tc->session, (unsigned)ntohs(ca.sin_port),
        (unsigned)ntohs(ca.sin_port) + 1u);
    CHECK(tc_request(tc, req) == 500);
    g_rs->bind_addr = saved_bind;
    CHECK(!g_rs->clients[slot].track[V380_RTSP_TRACK_VIDEO].set_up);
    CHECK(g_rs->clients[slot].track[V380_RTSP_TRACK_VIDEO].rtp_fd == -1);
    teardown(tc, 5u);
    tc_close(tc);
    table_is_idle();
    server_stop();
    return 0;
}

static void md5_hex(const char *data, char out[33])
{
    static const char digits[] = "0123456789abcdef";
    unsigned char md[EVP_MAX_MD_SIZE];
    unsigned int mdlen = 0u;
    CHECKV(EVP_Digest(data, strlen(data), md, &mdlen, EVP_md5(), NULL) == 1);
    CHECKV(mdlen == 16u);
    for (size_t i = 0u; i < 16u; i++) {
        out[2u * i] = digits[md[i] >> 4u];
        out[(2u * i) + 1u] = digits[md[i] & 0x0fu];
    }
    out[32] = '\0';
}

static void rtsp_digest_header(const char *method, const char *uri,
                               const char *nonce, const char *password,
                               char *out, size_t cap)
{
    char buf[320];
    char ha1[33];
    char ha2[33];
    char resp[33];
    (void)snprintf(buf, sizeof(buf), "v380:%s:%s", V380_DIGEST_REALM, password);
    md5_hex(buf, ha1);
    (void)snprintf(buf, sizeof(buf), "%s:%s", method, uri);
    md5_hex(buf, ha2);
    (void)snprintf(buf, sizeof(buf), "%s:%s:%s", ha1, nonce, ha2);
    md5_hex(buf, resp);
    (void)snprintf(out, cap,
                   "Digest username=\"v380\", realm=\"%s\", nonce=\"%s\", "
                   "uri=\"%s\", response=\"%s\"",
                   V380_DIGEST_REALM, nonce, uri, resp);
}

static void extract_nonce(const char *resp, char nonce[33])
{
    const char *p = strstr(resp, "nonce=\"");
    CHECKV(p != NULL);
    p += strlen("nonce=\"");
    for (size_t i = 0u; i < 32u; i++) {
        CHECKV((p[i] >= '0') &&
               ((p[i] <= '9') || ((p[i] >= 'a') && (p[i] <= 'f'))));
        nonce[i] = p[i];
    }
    nonce[32] = '\0';
}

/* Optional RTSP Digest authentication: unauthenticated and wrong-password
 * requests get 401 with a challenge; a valid Digest retry is served. */
static int rtsp_digest_auth(void)
{
    tclient *tc = &g_tc[0];
    char nonce[33];
    char auth[V380_DIGEST_HEADER_MAX];
    char req[2048];
    char url[128];
    server_start_full(true, false, "v380", "secret");
    tc_open(tc);
    CHECK(tc_request(tc, "OPTIONS * RTSP/1.0\r\nCSeq: 1\r\n\r\n") == 401);
    CHECK(strstr(tc->resp,
                 "WWW-Authenticate: Digest realm=\"v380-restreamer\"") != NULL);
    CHECK(strstr(tc->resp, "nonce=\"") != NULL);
    extract_nonce(tc->resp, nonce);
    rtsp_digest_header("OPTIONS", "*", nonce, "secret", auth, sizeof(auth));
    (void)snprintf(req, sizeof(req),
                   "OPTIONS * RTSP/1.0\r\nCSeq: 2\r\nAuthorization: %s\r\n\r\n",
                   auth);
    CHECK(tc_request(tc, req) == 200);
    rtsp_digest_header("OPTIONS", "*", nonce, "wrong", auth, sizeof(auth));
    (void)snprintf(req, sizeof(req),
                   "OPTIONS * RTSP/1.0\r\nCSeq: 3\r\nAuthorization: %s\r\n\r\n",
                   auth);
    CHECK(tc_request(tc, req) == 401);
    (void)snprintf(url, sizeof(url), "rtsp://127.0.0.1:%u/cam/front/sd",
                   (unsigned)g_rs->port);
    (void)snprintf(req, sizeof(req), "DESCRIBE %s RTSP/1.0\r\nCSeq: 4\r\n\r\n",
                   url);
    CHECK(tc_request(tc, req) == 401);
    rtsp_digest_header("DESCRIBE", url, nonce, "secret", auth, sizeof(auth));
    (void)snprintf(
        req, sizeof(req),
        "DESCRIBE %s RTSP/1.0\r\nCSeq: 5\r\nAuthorization: %s\r\n\r\n", url,
        auth);
    CHECK(tc_request(tc, req) == 200);
    CHECK(strstr(tc->resp, "sprop-parameter-sets=") != NULL);
    /* live555 signs SETUP with the Content-Base URL, not the track URL. */
    char base[160];
    char setup_url[192];
    (void)snprintf(base, sizeof(base), "%s/", url);
    (void)snprintf(setup_url, sizeof(setup_url), "%strackID=0", base);
    rtsp_digest_header("SETUP", base, nonce, "secret", auth, sizeof(auth));
    (void)snprintf(req, sizeof(req),
                   "SETUP %s RTSP/1.0\r\nCSeq: 6\r\nAuthorization: %s\r\n"
                   "Transport: RTP/AVP/TCP;unicast;interleaved=0-1\r\n\r\n",
                   setup_url, auth);
    CHECK(tc_request(tc, req) == 200);
    tc_close(tc);
    table_is_idle();
    server_stop();
    return 0;
}

/* SDP: a DESCRIBE waits for SPS/PPS, is answered as soon
 * as they arrive, and goes without sprop when the wait runs out. */
static int describe_waits_for_params(void)
{
    tclient *tc = &g_tc[0];
    uint32_t slot;
    static const char describe5[] =
        "DESCRIBE /cam/front/sd RTSP/1.0\r\nCSeq: 5\r\n\r\n";
    static const char describe8[] =
        "DESCRIBE /cam/front/sd RTSP/1.0\r\nCSeq: 8\r\n\r\n";
    server_start(false, false); /* the stream has not delivered SPS/PPS yet */
    tc_open(tc);
    tc_send(tc, describe5, strlen(describe5));
    slot = wait_active_slot();
    wait_sdp_flag(slot);
    CHECK(tc_nothing_pending(tc)); /* the answer is deferred */
    CHECK(tc_request(tc, "OPTIONS * RTSP/1.0\r\nCSeq: 6\r\n\r\n") == 200);
    CHECK(tc_request(
              tc,
              "SETUP /cam/front/sd RTSP/1.0\r\nCSeq: 7\r\n"
              "Transport: RTP/AVP/TCP;unicast;interleaved=0-1\r\n\r\n") == 503);
    CHECK(g_rs->clients[slot].wait_sdp);
    build_au(true, true, 10u); /* the parameter sets arrive */
    publish();
    CHECK(read_response(tc, WAIT_MS) == 200);
    CHECK(strstr(tc->resp, "CSeq: 5\r\n") != NULL);
    CHECK(strstr(tc->resp, "sprop-parameter-sets=Z0LADKY=,aMhC") != NULL);
    CHECK(!g_rs->clients[slot].wait_sdp);
    /* No parameter sets within the wait: the answer omits sprop. */
    g_cam.streams[V380_STREAM_SD].h264.valid = false;
    tc_send(tc, describe8, strlen(describe8));
    wait_sdp_flag(slot);
    CHECK(tc_nothing_pending(tc));
    g_rs->clients[slot].sdp_deadline_ms = 0u; /* the wait is over */
    fire_timer(slot);
    CHECK(read_response(tc, WAIT_MS) == 200);
    CHECK(strstr(tc->resp, "CSeq: 8\r\n") != NULL);
    CHECK(strstr(tc->resp, "sprop-parameter-sets") == NULL);
    CHECK(tc_request(tc, "TEARDOWN * RTSP/1.0\r\nCSeq: 9\r\n\r\n") == 200);
    CHECK(tc_at_eof(tc));
    tc_close(tc);
    table_is_idle();
    server_stop();
    return 0;
}

/* A pipelined DESCRIBE while one waits for SPS/PPS is answered in order:
 * the pending request first, then the new one, and the wait is cleared so
 * the client's SETUP is not rejected with 503. */
static int describe_pending_second_request(void)
{
    tclient *tc = &g_tc[0];
    uint32_t slot;
    static const char describe5[] =
        "DESCRIBE /cam/front/sd RTSP/1.0\r\nCSeq: 5\r\n\r\n";
    static const char describe8[] =
        "DESCRIBE /cam/front/sd RTSP/1.0\r\nCSeq: 8\r\n\r\n";
    server_start(false, false); /* the stream has not delivered SPS/PPS yet */
    tc_open(tc);
    tc_send(tc, describe5, strlen(describe5));
    slot = wait_active_slot();
    wait_sdp_flag(slot);
    CHECK(tc_nothing_pending(tc));
    /* The cache becomes valid while the first answer is still pending. */
    g_cam.streams[V380_STREAM_SD].h264.valid = true;
    tc_send(tc, describe8, strlen(describe8));
    CHECK(read_response(tc, WAIT_MS) == 200);
    CHECK(strstr(tc->resp, "CSeq: 5\r\n") != NULL);
    CHECK(strstr(tc->resp, "sprop-parameter-sets=") != NULL);
    CHECK(read_response(tc, WAIT_MS) == 200);
    CHECK(strstr(tc->resp, "CSeq: 8\r\n") != NULL);
    CHECK(!g_rs->clients[slot].wait_sdp);
    /* The old deadline must not produce a third answer. */
    fire_timer(slot);
    CHECK(tc_nothing_pending(tc));
    /* With the wait cleared, SETUP for the described stream is served. */
    CHECK(tc_request(tc, "SETUP /cam/front/sd RTSP/1.0\r\nCSeq: 9\r\n"
                         "Transport: RTP/AVP/TCP;unicast;interleaved=0-1\r\n\r\n") ==
          200);
    CHECK(tc_request(tc, "TEARDOWN * RTSP/1.0\r\nCSeq: 10\r\n\r\n") == 200);
    CHECK(tc_at_eof(tc));
    tc_close(tc);
    table_is_idle();
    server_stop();
    return 0;
}

/* One access unit larger than a queue chunk must arrive as an unbroken
 * run of interleaved frames: every chunk records its own fill level, and
 * the queue accounting returns to empty once the burst is sent. */
static int chunk_rollover(void)
{
    /* SPS (21) + PPS (19) + a 200001-byte IDR in 145 FU-A packets
     * (202610 interleaved bytes, including every RTP/FU header). */
    static const size_t expected = 202650u;
    tclient *tc = &g_tc[0];
    uint32_t slot;
    size_t off = 0;
    unsigned frames = 0;
    server_start(true, false);
    tc_open(tc);
    (void)play_tcp(tc, 0u, 1u);
    slot = active_slot();
    build_au(true, true, 200000u);
    publish();
    for (int i = 0; (i < 100) && (tc->len < expected); i++) {
        pump(PUMP_MS);
        tc_collect(tc);
    }
    CHECK(tc->len >= expected);
    CHECK(g_rs->clients[slot].q_count == 0u);
    CHECK(g_rs->clients[slot].q_bytes == 0u);
    CHECK(!g_rs->clients[slot].want_out);
    while ((tc->len - off) >= V380_RTP_INTERLEAVED_HEADER) {
        size_t total;
        CHECK(tc->buf[off] == V380_RTP_MAGIC);
        total = V380_RTP_INTERLEAVED_HEADER +
                (size_t)v380_rtp_frame_len(tc->buf + off);
        if (total > (tc->len - off)) {
            break;
        }
        off += total;
        frames++;
    }
    CHECK(frames == 147u);
    CHECK(off == tc->len);
    teardown(tc, 4u);
    table_is_idle();
    server_stop();
    return 0;
}

/* The UDP path reads the same interleaved chunk layout: a frame crossing a
 * chunk boundary must not turn the padding into bogus datagrams. */
static int chunk_rollover_udp(void)
{
    tclient *tc = &g_tc[0];
    unsigned first = 0;
    unsigned server_port = 0;
    uint32_t slot;
    static uint8_t datagram[2048];
    size_t len = 0;
    size_t payload = 0;
    unsigned packets = 0;
    server_start(true, false);
    tc_open(tc);
    first = play_udp(tc, &server_port);
    slot = active_slot();
    build_au(true, true, 70000u);
    publish();
    while (udp_read(tc->rtp, datagram, sizeof(datagram), &len)) {
        CHECK((datagram[0] == 0x80u) &&
              ((datagram[1] & 0x7fu) == V380_RTP_PT_H264));
        CHECK(be16(datagram + 2) == (uint16_t)(first + packets));
        CHECK(be32(datagram + 8) == tc->ssrc);
        payload += len - V380_RTP_HEADER_LEN;
        packets++;
        if (packets == 53u) {
            break;
        }
    }
    /* SPS + PPS + 51 FU-A fragments of a 70001-byte IDR; each fragment
     * carries a two-byte FU indicator/header in the RTP payload. */
    CHECK(packets == 53u);
    CHECK(payload == sizeof(sps) + sizeof(pps) + 70000u + (2u * 51u));
    CHECK(g_rs->clients[slot].q_count == 0u);
    CHECK(g_rs->clients[slot].q_bytes == 0u);
    teardown(tc, 4u);
    CHECK(tc_at_eof(tc));
    tc_close(tc);
    table_is_idle();
    server_stop();
    return 0;
}

/* A response queued behind a large media backlog must appear as one
 * contiguous RTSP head: interleaved frames may precede or follow it, but
 * never split it. */
static int response_while_backlogged(void)
{
    tclient *tc = &g_tc[0];
    char req[512];
    uint32_t slot;
    int sndbuf = 4096;
    const uint8_t *head = NULL;
    server_start(true, false);
    tc_open_with_rcvbuf(tc, 4096);
    (void)play_tcp(tc, 0u, 1u);
    slot = active_slot();
    CHECK(setsockopt(g_rs->clients[slot].fd, SOL_SOCKET, SO_SNDBUF, &sndbuf,
                     sizeof(sndbuf)) == 0);
    build_au(true, true, 200000u);
    publish();
    (void)snprintf(req, sizeof(req),
                   "GET_PARAMETER * RTSP/1.0\r\nCSeq: 4\r\nSession: %s\r\n\r\n",
                   tc->session);
    tc_send(tc, req, strlen(req));
    for (int i = 0; (i < 200) &&
                    ((head = find_bytes(tc->buf, tc->len,
                                        "RTSP/1.0 200 OK")) == NULL);
         i++) {
        pump(PUMP_MS);
        tc_collect(tc);
    }
    CHECK(head != NULL);
    if (head != NULL) {
        size_t off = (size_t)(head - tc->buf);
        const uint8_t *end =
            find_bytes(head, tc->len - off, "\r\n\r\n");
        CHECK(end != NULL);
        if (end != NULL) {
            size_t head_len = (size_t)(end - head) + 4u;
            for (size_t i = 0; i < head_len; i++) {
                CHECK(head[i] != (uint8_t)V380_RTP_MAGIC);
            }
            CHECK(find_bytes(head, head_len, "CSeq: 4\r\n") != NULL);
            CHECK(find_bytes(head, head_len, "Session: ") != NULL);
        }
    }
    /* The receive buffer may end inside an interleaved frame; the TCP
     * teardown helper would try to parse it as a response. Closing the
     * control connection reaches the same cleanup path. */
    tc_close(tc);
    table_is_idle();
    server_stop();
    return 0;
}

/* backpressure: a queue busy for more than two seconds loses
 * non-keyframes but still gets keyframes, and a client that cannot drain
 * for ten seconds is disconnected. */
static int backpressure(void)
{
    v380_rtsp_client *c = NULL;
    tclient *tc = &g_tc[0];
    uint32_t slot;
    uint64_t queued = 0;
    size_t received = 0;
    int sndbuf = 4096;
    CHECK(v380_rtsp_queue_decision(0u, false) == V380_RTSP_Q_SEND);
    CHECK(v380_rtsp_queue_decision(2000u, true) == V380_RTSP_Q_SEND);
    CHECK(v380_rtsp_queue_decision(2000u, false) == V380_RTSP_Q_SEND);
    CHECK(v380_rtsp_queue_decision(2001u, false) == V380_RTSP_Q_DROP);
    CHECK(v380_rtsp_queue_decision(3000u, true) == V380_RTSP_Q_SEND);
    CHECK(v380_rtsp_queue_decision(10000u, true) == V380_RTSP_Q_SEND);
    CHECK(v380_rtsp_queue_decision(10001u, true) == V380_RTSP_Q_SLOW);
    CHECK(v380_rtsp_queue_decision(10001u, false) == V380_RTSP_Q_SLOW);
    server_start(true, false);
    /* A client that stops reading, with tiny socket buffers on both sides
     * (the server's is shrunk from the test): one large keyframe overflows
     * them and stays genuinely queued. */
    tc_open_with_rcvbuf(tc, 4096);
    (void)play_tcp(tc, 0u, 1u);
    slot = active_slot();
    CHECK(setsockopt(g_rs->clients[slot].fd, SOL_SOCKET, SO_SNDBUF, &sndbuf,
                     sizeof(sndbuf)) == 0);
    build_au(true, true, 200000u);
    publish();
    c = &g_rs->clients[slot];
    CHECK(c->track[V380_RTSP_TRACK_VIDEO].keyed);
    CHECK((c->q_bytes > 0u) && (c->q_count > 0u));
    queued = c->track[V380_RTSP_TRACK_VIDEO].packets;
    /* Only the age of the backlog is simulated: three seconds. */
    c->queued_since_ms -= 3000u;
    build_au(false, false, 30u);
    publish();
    CHECK((c->track[V380_RTSP_TRACK_VIDEO].packets == queued) && (c->track[V380_RTSP_TRACK_VIDEO].dropped == 1u));
    /* A dropped P-frame unkeys the track: the next keyframe restarts the
     * stream and carries the cached SPS/PPS again. */
    CHECK(!c->track[V380_RTSP_TRACK_VIDEO].keyed);
    build_au(false, false, 30u);
    publish(); /* gated: no keyframe yet, nothing sent */
    CHECK(c->track[V380_RTSP_TRACK_VIDEO].packets == queued);
    build_au(false, true, 30u);
    publish();
    CHECK(c->track[V380_RTSP_TRACK_VIDEO].keyed);
    CHECK(c->track[V380_RTSP_TRACK_VIDEO].packets == queued + 3u); /* SPS, PPS, IDR */
    /* Eleven seconds without draining: the client is disconnected. */
    c->queued_since_ms -= 8000u;
    build_au(false, false, 30u);
    publish();
    CHECK(active_slots() == 0u);
    /* What the socket took is still readable; then the connection ends. */
    received = 0u;
    for (;;) {
        ssize_t n = recv(tc->fd, tc->buf, 1u, 0);
        if (n == 0) {
            break;
        }
        CHECK(n > 0);
        received += (size_t)n;
    }
    CHECK(received > 0u);
    tc_close(tc);
    table_is_idle();
    server_stop();
    return 0;
}

static int liveness_and_limits(void)
{
    tclient *tc = &g_tc[0];
    uint32_t slot;
    static char flood[(V380_RTSP_RATE_LIMIT + 6u) * 40u];
    size_t used = 0;
    server_start(true, false);
    /* A client that never sends anything is dropped at the timeout. */
    tc_open(tc);
    slot = wait_active_slot();
    g_rs->clients[slot].last_activity_ms -= V380_RTSP_SESSION_TIMEOUT_MS;
    fire_timer(slot);
    CHECK(active_slots() == 0u);
    CHECK(tc_at_eof(tc));
    tc_close(tc);
    /* A session that has not reached PLAY is dropped at the setup timeout
     * even when keepalives refresh its last activity. */
    tc_open(tc);
    slot = wait_active_slot();
    uint64_t setup_deadline = g_rs->clients[slot].setup_deadline_ms;
    CHECK(setup_deadline > 0u);
    CHECK(tc_request(tc, "OPTIONS * RTSP/1.0\r\nCSeq: 1\r\n\r\n") == 200);
    CHECK(g_rs->clients[slot].setup_deadline_ms == setup_deadline);
    g_rs->clients[slot].setup_deadline_ms = 1u;
    fire_timer(slot);
    CHECK(active_slots() == 0u);
    CHECK(tc_at_eof(tc));
    tc_close(tc);
    /* More requests than one window allows: the client is dropped. */
    tc_open(tc);
    for (unsigned i = 0; i <= V380_RTSP_RATE_LIMIT + 4u; i++) {
        used += (size_t)snprintf(flood + used, sizeof(flood) - used,
                                 "OPTIONS * RTSP/1.0\r\nCSeq: %u\r\n\r\n", i);
    }
    CHECK(tc_exchange(tc, flood, used) == 200); /* answers come until then */
    wait_active_count(0u); /*...and then the client is dropped */
    tc_close(tc);
    /* One address can hold at most V380_RTSP_MAX_NONPLAYING_PER_IP sessions
     * that have not reached PLAY; once they play, the larger overall per-IP
     * cap, half the client table for a 16-camera NVR, applies. The sockets
     * are opened in bursts, the way an NVR connects. */
    {
        int fds[V380_RTSP_MAX_PER_IP];
        struct sockaddr_in sa;
        char byte;
        (void)memset(&sa, 0, sizeof(sa));
        sa.sin_family = AF_INET;
        sa.sin_port = htons(g_rs->port);
        sa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        unsigned accepted = 0u;
        uint64_t rejected_before = g_rs->stats.rejected_ip;
        while (accepted < (unsigned)V380_RTSP_MAX_PER_IP) {
            unsigned batch = 0u;
            for (; (batch < V380_RTSP_MAX_NONPLAYING_PER_IP) &&
                   (accepted < (unsigned)V380_RTSP_MAX_PER_IP);
                 batch++, accepted++) {
                fds[accepted] = socket(AF_INET, SOCK_STREAM, 0);
                CHECK(fds[accepted] >= 0);
                CHECK(connect(fds[accepted], (const struct sockaddr *)&sa,
                              sizeof(sa)) == 0);
            }
            wait_active_count(accepted);
            int extra = socket(AF_INET, SOCK_STREAM, 0);
            CHECK(extra >= 0);
            CHECK(connect(extra, (const struct sockaddr *)&sa, sizeof(sa)) ==
                  0);
            set_timeout(extra);
            pump(PUMP_MS);
            CHECK(recv(extra, &byte, 1u, 0) == 0); /* refused and closed */
            CHECK(close(extra) == 0);
            CHECK(g_rs->stats.rejected_ip == rejected_before + 1u);
            rejected_before++;
            /* The accepted batch reaches PLAY, freeing the non-playing slots
             * while keeping its playing sessions in the table. */
            for (uint32_t i = 0u; i < V380_RTSP_MAX_CLIENTS; i++) {
                if (g_rs->clients[i].active) {
                    g_rs->clients[i].state = V380_RTSP_CS_PLAYING;
                }
            }
        }
        CHECK(active_slots() == (unsigned)V380_RTSP_MAX_PER_IP);
        /* At the overall per-IP cap an extra PLAYING session is refused. */
        int extra = socket(AF_INET, SOCK_STREAM, 0);
        CHECK(extra >= 0);
        CHECK(connect(extra, (const struct sockaddr *)&sa, sizeof(sa)) == 0);
        set_timeout(extra);
        pump(PUMP_MS);
        CHECK(recv(extra, &byte, 1u, 0) == 0);
        CHECK(g_rs->stats.rejected_ip == rejected_before + 1u);
        CHECK(close(extra) == 0);
        for (int i = 0; i < V380_RTSP_MAX_PER_IP; i++) {
            CHECK(close(fds[i]) == 0);
        }
    }
    table_is_idle();
    server_stop();
    return 0;
}

/* Request bodies and oversized interleaved frames are skipped in the
 * stream; what follows them is still served. */
static int framing(void)
{
    tclient *tc = &g_tc[0];
    uint32_t slot;
    static uint8_t big[V380_RTP_INTERLEAVED_HEADER + 20000u];
    static const uint8_t rr[8] = {0x80, 201, 0, 1, 0, 0, 0, 0};
    server_start(true, false);
    tc_open(tc);
    CHECK(tc_request(tc, "SET_PARAMETER * RTSP/1.0\r\nCSeq: 1\r\n"
                         "Content-Length: 5\r\n\r\nabcde"
                         "OPTIONS * RTSP/1.0\r\nCSeq: 2\r\n\r\n") == 200);
    CHECK(strstr(tc->resp, "CSeq: 1\r\n") != NULL);
    CHECK(read_response(tc, WAIT_MS) == 200);
    CHECK(strstr(tc->resp, "CSeq: 2\r\n") != NULL);
    /* An interleaved RTCP frame from the client refreshes the session. */
    slot = active_slot();
    {
        uint8_t frame[V380_RTP_INTERLEAVED_HEADER + sizeof(rr)];
        frame[0] = V380_RTP_MAGIC;
        frame[1] = 1u;
        frame[2] = 0;
        frame[3] = (uint8_t)sizeof(rr);
        (void)memcpy(frame + 4, rr, sizeof(rr));
        g_rs->clients[slot].last_activity_ms = 0u;
        tc_send(tc, frame, sizeof(frame));
        wait_interleaved(slot);
    }
    CHECK(tc_nothing_pending(tc)); /* interleaved input gets no RTSP answer */
    CHECK((g_rs->clients[slot].rtcp_rx == 1u) &&
          (g_rs->clients[slot].last_activity_ms > 0u));
    /* A frame larger than the receive buffer is dropped as it arrives. */
    (void)memset(big, 0, sizeof(big));
    big[0] = V380_RTP_MAGIC;
    big[1] = 1u;
    big[2] = (uint8_t)((20000u >> 8) & 0xffu);
    big[3] = (uint8_t)(20000u & 0xffu);
    tc_send(tc, big, sizeof(big));
    CHECK(tc_request(tc, "OPTIONS * RTSP/1.0\r\nCSeq: 3\r\n\r\n") == 200);
    /* A receiver report glued behind a request in one segment, the way a
     * live555 client sends it: the request is served, the frame counted. */
    {
        static const char options[] = "OPTIONS * RTSP/1.0\r\nCSeq: 4\r\n\r\n";
        static const uint8_t report[12] = {'$', 1, 0, 8, 0x80, 201,
                                           0,   1, 0, 0, 0,    1};
        uint8_t segment[sizeof(options) - 1u + sizeof(report)];
        (void)memcpy(segment, options, sizeof(options) - 1u);
        (void)memcpy(segment + sizeof(options) - 1u, report, sizeof(report));
        CHECK(tc_exchange(tc, segment, sizeof(segment)) == 200);
    }
    wait_interleaved(slot);
    CHECK(g_rs->clients[slot].rtcp_rx == 2u);
    CHECK(tc_request(tc, "TEARDOWN * RTSP/1.0\r\nCSeq: 5\r\n\r\n") == 200);
    CHECK(tc_at_eof(tc));
    tc_close(tc);
    table_is_idle();
    server_stop();
    return 0;
}

/* Request limits as the receive loop applies them:
 * a head of exactly the limit is served and one byte more is refused,
 * and a body of the largest size is skipped in the stream. */
static int request_limits(void)
{
    tclient *tc = &g_tc[0];
    static char head[V380_RTSP_HEAD_MAX + 64];
    static char big[V380_RTSP_BODY_MAX + 128];
    size_t pad;
    size_t used;
    int n;
    server_start(true, false);
    tc_open(tc);
    n = snprintf(head, sizeof(head),
                 "OPTIONS * RTSP/1.0\r\nCSeq: 1\r\nX-Pad: ");
    pad = (size_t)V380_RTSP_HEAD_MAX - (size_t)n - 4u;
    (void)memset(head + n, 'A', pad);
    (void)memcpy(head + n + pad, "\r\n\r\n", 4u);
    CHECK(tc_exchange(tc, head, (size_t)V380_RTSP_HEAD_MAX) == 200);
    head[(size_t)n + pad] = 'A'; /* one byte over the limit */
    CHECK(tc_exchange(tc, head, (size_t)V380_RTSP_HEAD_MAX + 1u) == 400);
    CHECK(tc_at_eof(tc));
    tc_close(tc);
    tc_open(tc);
    used = (size_t)snprintf(big, sizeof(big),
                            "SET_PARAMETER * RTSP/1.0\r\nCSeq: 1\r\n"
                            "Content-Length: %u\r\n\r\n",
                            (unsigned)V380_RTSP_BODY_MAX);
    (void)memset(big + used, 0x55, (size_t)V380_RTSP_BODY_MAX);
    used += (size_t)V380_RTSP_BODY_MAX;
    used += (size_t)snprintf(big + used, sizeof(big) - used,
                             "OPTIONS * RTSP/1.0\r\nCSeq: 2\r\n\r\n");
    CHECK(tc_exchange(tc, big, used) == 200);
    CHECK(strstr(tc->resp, "CSeq: 1\r\n") != NULL);
    CHECK(read_response(tc, WAIT_MS) ==
          200); /* served after the skipped body */
    CHECK(strstr(tc->resp, "CSeq: 2\r\n") != NULL);
    CHECK(tc_request(tc, "TEARDOWN * RTSP/1.0\r\nCSeq: 3\r\n\r\n") == 200);
    CHECK(tc_at_eof(tc));
    tc_close(tc);
    table_is_idle();
    server_stop();
    return 0;
}

/* M5: SDP advertises trackID=1 when audio is enabled; SETUP enforces channel
 * uniqueness, single transport per session, and session-stream binding. */
static int audio_track_offered(void)
{
    tclient *tc = &g_tc[0];
    char req[512];
    unsigned saved_ssrc = 0;
    server_start(true, true);
    /* Configure HD too so cross-stream SETUP tests session binding (454),
     * not missing stream (404). */
    g_cam.streams[V380_STREAM_HD].configured = true;
    g_cam.streams[V380_STREAM_HD].audio_enabled = true;
    tc_open(tc);
    CHECK(tc_request(tc, "DESCRIBE /cam/front/sd RTSP/1.0\r\nCSeq: 1\r\n\r\n") ==
          200);
    CHECK(strstr(tc->resp, "m=audio 0 RTP/AVP 8\r\n") != NULL);
    CHECK(strstr(tc->resp, "a=rtpmap:8 PCMA/8000/1\r\n") != NULL);
    CHECK(strstr(tc->resp, "a=ptime:20\r\n") != NULL);
    CHECK(strstr(tc->resp, "a=control:trackID=1\r\n") != NULL);
    CHECK(tc_request(
              tc,
              "DESCRIBE /cam/front/sd/trackID=1 RTSP/1.0\r\nCSeq: 2\r\n\r\n") ==
          200);
    CHECK(tc_request(
              tc,
              "DESCRIBE /cam/front/sd/trackID=2 RTSP/1.0\r\nCSeq: 3\r\n\r\n") ==
          404);
    setup_video_tcp(tc, 0u, 1u);
    /* Interleaved channel collisions and transport switches are 461. */
    CHECK(setup_audio_tcp(tc, 0u, 1u) == 461);
    CHECK(setup_audio_tcp(tc, 1u, 2u) == 461);
    snprintf(req, sizeof(req),
             "SETUP rtsp://127.0.0.1:%u/cam/front/sd/trackID=1 RTSP/1.0\r\n"
             "CSeq: 21\r\nSession: %s\r\n"
             "Transport: RTP/AVP;unicast;client_port=50000-50001\r\n\r\n",
             (unsigned)g_rs->port, tc->session);
    CHECK(tc_request(tc, req) == 461);
    /* Another stream in the same session is 454. */
    snprintf(req, sizeof(req),
             "SETUP rtsp://127.0.0.1:%u/cam/front/hd/trackID=1 RTSP/1.0\r\n"
             "CSeq: 22\r\nSession: %s\r\n"
             "Transport: RTP/AVP/TCP;unicast;interleaved=4-5\r\n\r\n",
             (unsigned)g_rs->port, tc->session);
    CHECK(tc_request(tc, req) == 454);
    /* Disjoint TCP channels succeed with their own SSRC. */
    CHECK(setup_audio_tcp(tc, 4u, 5u) == 200);
    CHECK(tc->audio_ssrc != tc->ssrc);
    saved_ssrc = tc->audio_ssrc;
    /* Re-SETUP of an already-configured track echoes its transport. */
    CHECK(setup_audio_tcp(tc, 4u, 5u) == 200);
    CHECK(tc->audio_ssrc == saved_ssrc);
    (void)play_session(tc);
    CHECK(setup_audio_tcp(tc, 4u, 5u) == 200);
    teardown(tc, 30u);
    CHECK(tc_at_eof(tc));
    tc_close(tc);
    table_is_idle();
    server_stop();
    return 0;
}

/* M5: two-track TCP interleaved session. Audio flows without waiting for a
 * video keyframe, carries PT 8 with 160-byte payloads and +160 timestamps
 * under its own SSRC/sequence, and both tracks emit SR and BYE. */
static int two_tracks_tcp(void)
{
    tclient *tc = &g_tc[0];
    unsigned vseq = 0;
    uint32_t first_ats = 0;
    uint32_t slot;
    rtp_pkt p;
    size_t off = 0;
    size_t at = 0u;
    sr_window window;
    uint8_t ch = 0;
    uint8_t pt = 0;
    uint32_t ssrc = 0;
    size_t rlen = 0;
    server_start(true, true);
    fill_audio();
    tc_open(tc);
    setup_video_tcp(tc, 0u, 1u);
    CHECK(setup_audio_tcp(tc, 2u, 3u) == 200);
    CHECK(tc->audio_ssrc != tc->ssrc);
    vseq = play_session(tc);
    slot = active_slot();
    /* Audio is delivered immediately, before any video keyframe arrives. */
    publish_audio();
    tc_collect(tc);
    off = 0u;
    for (unsigned i = 0; i < AUDIO_PACKETS; i++) {
        get_any_frame(tc, &off, &p);
        if (i == 0u) {
            first_ats = p.ts;
        }
        CHECK((p.channel == 2u) && (p.pt == V380_RTP_PT_PCMA) && !p.marker);
        CHECK((p.ssrc == tc->audio_ssrc) &&
              (p.seq == (uint16_t)(tc->audio_seq + i)));
        CHECK(p.ts == first_ats + (i * V380_AUDIO_PACKET_BYTES));
        CHECK((p.len == V380_AUDIO_PACKET_BYTES) &&
              (memcmp(p.payload, g_audio + (i * V380_AUDIO_PACKET_BYTES),
                      V380_AUDIO_PACKET_BYTES) == 0));
    }
    CHECK(off == tc->len);
    tc_drop_frames(tc);
    /* Video arrives on its own channel and SSRC once a keyframe is published. */
    build_au(true, true, 120u);
    publish();
    tc_collect(tc);
    off = 0u;
    for (unsigned i = 0; i < 3u; i++) {
        get_frame(tc, &off, &p);
        CHECK((p.channel == 0u) && (p.ssrc == tc->ssrc) &&
              (p.seq == (uint16_t)(vseq + i)));
    }
    CHECK(off == tc->len);
    tc_drop_frames(tc);
    /* One RTCP SR per set-up track on its own RTCP channel and SSRC, each
     * naming the same instant in its own clock and in wall time. */
    g_rs->clients[slot].sr_due_ms -= V380_RTSP_SR_INTERVAL_MS;
    sr_window_open(&window);
    fire_timer(slot);
    sr_window_close(&window);
    tc_collect(tc);
    off = 0u;
    at = off;
    get_rtcp(tc, &off, &ch, &pt, &ssrc, &rlen);
    CHECK((ch == 1u) && (pt == V380_RTCP_PT_SR) && (ssrc == tc->ssrc) &&
          (rlen == V380_RTCP_SR_BYTES));
    check_sender_report(tc->buf + at, &window, false);
    at = off;
    get_rtcp(tc, &off, &ch, &pt, &ssrc, &rlen);
    CHECK((ch == 3u) && (pt == V380_RTCP_PT_SR) && (ssrc == tc->audio_ssrc) &&
          (rlen == V380_RTCP_SR_BYTES));
    check_sender_report(tc->buf + at, &window, true);
    CHECK(off == tc->len);
    teardown(tc, 40u);
    /* Two RTCP BYEs (one per track), then EOF. */
    tc_collect(tc);
    off = 0u;
    get_rtcp(tc, &off, &ch, &pt, &ssrc, &rlen);
    CHECK((ch == 1u) && (pt == V380_RTCP_PT_BYE) && (ssrc == tc->ssrc) &&
          (rlen == V380_RTCP_BYE_BYTES));
    get_rtcp(tc, &off, &ch, &pt, &ssrc, &rlen);
    CHECK((ch == 3u) && (pt == V380_RTCP_PT_BYE) && (ssrc == tc->audio_ssrc) &&
          (rlen == V380_RTCP_BYE_BYTES));
    CHECK(off == tc->len);
    tc->len = 0u;
    CHECK(tc_at_eof(tc));
    tc_close(tc);
    table_is_idle();
    server_stop();
    return 0;
}

/* M5: a client that sets up only video receives no audio frames, only one SR,
 * and cannot add trackID=1 after PLAY (455). */
static int video_only_client_gets_no_audio(void)
{
    tclient *tc = &g_tc[0];
    uint32_t slot;
    rtp_pkt p;
    size_t off = 0;
    uint8_t ch = 0;
    uint8_t pt = 0;
    uint32_t ssrc = 0;
    size_t rlen = 0;
    server_start(true, true);
    fill_audio();
    tc_open(tc);
    (void)play_tcp(tc, 0u, 1u);
    slot = active_slot();
    CHECK(setup_audio_tcp(tc, 2u, 3u) == 455);
    publish_audio();
    tc_collect(tc);
    CHECK(tc->len == 0u);
    build_au(true, true, 40u);
    publish();
    tc_collect(tc);
    off = 0u;
    for (unsigned i = 0; i < 3u; i++) {
        get_frame(tc, &off, &p);
        CHECK((p.channel == 0u) && (p.pt == V380_RTP_PT_H264));
    }
    CHECK(off == tc->len);
    tc_drop_frames(tc);
    g_rs->clients[slot].sr_due_ms -= V380_RTSP_SR_INTERVAL_MS;
    fire_timer(slot);
    tc_collect(tc);
    off = 0u;
    get_rtcp(tc, &off, &ch, &pt, &ssrc, &rlen);
    CHECK((ch == 1u) && (pt == V380_RTCP_PT_SR) && (ssrc == tc->ssrc) &&
          (rlen == V380_RTCP_SR_BYTES));
    CHECK(off == tc->len);
    teardown(tc, 40u);
    tc_collect(tc);
    off = 0u;
    get_rtcp(tc, &off, &ch, &pt, &ssrc, &rlen);
    CHECK((ch == 1u) && (pt == V380_RTCP_PT_BYE) && (ssrc == tc->ssrc) &&
          (rlen == V380_RTCP_BYE_BYTES));
    CHECK(off == tc->len);
    tc->len = 0u;
    CHECK(tc_at_eof(tc));
    tc_close(tc);
    table_is_idle();
    server_stop();
    return 0;
}

/* M5: two-track UDP transport uses distinct server port pairs, delivers RTP
 * and RTCP independently per track, and drains client RRs on audio RTCP. */
static int two_tracks_udp(void)
{
    tclient *tc = &g_tc[0];
    unsigned vport = 0;
    unsigned aport = 0;
    unsigned vseq = 0;
    uint32_t first_ats = 0;
    uint32_t slot;
    static uint8_t datagram[2048];
    size_t len = 0;
    struct sockaddr_in sa;
    static const uint8_t rr[8] = {0x80, 201, 0, 1, 0, 0, 0, 0};
    server_start(true, true);
    fill_audio();
    tc_open(tc);
    setup_video_udp(tc, &vport);
    setup_audio_udp(tc, &aport);
    CHECK((aport != vport) && (aport != vport + 1u));
    CHECK(tc->audio_ssrc != tc->ssrc);
    vseq = play_session(tc);
    slot = active_slot();
    publish_audio();
    for (unsigned i = 0; i < AUDIO_PACKETS; i++) {
        CHECK(udp_read(tc->artp, datagram, sizeof(datagram), &len));
        CHECK((len == V380_RTP_HEADER_LEN + V380_AUDIO_PACKET_BYTES) &&
              (datagram[0] == 0x80u) && (datagram[1] == V380_RTP_PT_PCMA));
        CHECK(be16(datagram + 2) == (uint16_t)(tc->audio_seq + i));
        if (i == 0u) {
            first_ats = be32(datagram + 4);
        }
        CHECK(be32(datagram + 4) ==
              first_ats + (i * V380_AUDIO_PACKET_BYTES));
        CHECK(be32(datagram + 8) == tc->audio_ssrc);
        CHECK(memcmp(datagram + V380_RTP_HEADER_LEN,
                     g_audio + (i * V380_AUDIO_PACKET_BYTES),
                     V380_AUDIO_PACKET_BYTES) == 0);
    }
    /* No audio leaked onto the video socket. */
    CHECK(recv(tc->rtp, datagram, sizeof(datagram), MSG_DONTWAIT) < 0);
    build_au(true, true, 120u);
    publish();
    CHECK(udp_read(tc->rtp, datagram, sizeof(datagram), &len));
    CHECK((datagram[0] == 0x80u) && (datagram[1] == V380_RTP_PT_H264) &&
          (be16(datagram + 2) == (uint16_t)vseq) &&
          (be32(datagram + 8) == tc->ssrc));
    /* No video leaked onto the audio socket. */
    CHECK(recv(tc->artp, datagram, sizeof(datagram), MSG_DONTWAIT) < 0);
    /* A receiver report on the audio RTCP port reaches the server. */
    (void)memset(&sa, 0, sizeof(sa));
    sa.sin_family = AF_INET;
    sa.sin_port = htons((uint16_t)(aport + 1u));
    sa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    CHECK(sendto(tc->artcp, rr, sizeof(rr), 0, (const struct sockaddr *)&sa,
                 sizeof(sa)) == (ssize_t)sizeof(rr));
    wait_interleaved(slot);
    CHECK(g_rs->clients[slot].rtcp_rx == 1u);
    /* A receiver report from any other source address is ignored: it can
     * neither count nor keep the session alive. */
    {
        int other = socket(AF_INET, SOCK_DGRAM, 0);
        struct sockaddr_in src;
        uint64_t activity = g_rs->clients[slot].last_activity_ms;
        CHECK(other >= 0);
        (void)memset(&src, 0, sizeof(src));
        src.sin_family = AF_INET;
        src.sin_addr.s_addr = htonl(0x7f000002u); /* 127.0.0.2 */
        CHECK(bind(other, (const struct sockaddr *)&src, sizeof(src)) == 0);
        CHECK(sendto(other, rr, sizeof(rr), 0,
                     (const struct sockaddr *)&sa, sizeof(sa)) ==
              (ssize_t)sizeof(rr));
        for (int i = 0; i < 10; i++) {
            pump(PUMP_MS);
        }
        CHECK((g_rs->clients[slot].rtcp_rx == 1u) &&
              (g_rs->clients[slot].last_activity_ms == activity));
        CHECK(close(other) == 0);
    }
    /* SRs and BYEs arrive on both RTCP sockets with matching SSRCs. */
    g_rs->clients[slot].sr_due_ms -= V380_RTSP_SR_INTERVAL_MS;
    fire_timer(slot);
    CHECK(udp_read(tc->rtcp, datagram, sizeof(datagram), &len));
    CHECK((len == V380_RTCP_SR_BYTES) && (datagram[1] == V380_RTCP_PT_SR) &&
          (be32(datagram + 4) == tc->ssrc));
    CHECK(udp_read(tc->artcp, datagram, sizeof(datagram), &len));
    CHECK((len == V380_RTCP_SR_BYTES) && (datagram[1] == V380_RTCP_PT_SR) &&
          (be32(datagram + 4) == tc->audio_ssrc));
    teardown(tc, 50u);
    CHECK(udp_read(tc->rtcp, datagram, sizeof(datagram), &len));
    CHECK((len == V380_RTCP_BYE_BYTES) && (datagram[1] == V380_RTCP_PT_BYE) &&
          (be32(datagram + 4) == tc->ssrc));
    CHECK(udp_read(tc->artcp, datagram, sizeof(datagram), &len));
    CHECK((len == V380_RTCP_BYE_BYTES) && (datagram[1] == V380_RTCP_PT_BYE) &&
          (be32(datagram + 4) == tc->audio_ssrc));
    CHECK(tc_at_eof(tc));
    tc_close(tc);
    table_is_idle();
    server_stop();
    return 0;
}

/* A shared-pool shortage drops the frame and unkeys the track, but keeps the
 * client session alive; the next keyframe after the pool recovers is sent. */
static int pool_shortage_keeps_client(void)
{
    tclient *tc = &g_tc[0];
    uint32_t slot;
    size_t saved;
    server_start(true, false);
    tc_open(tc);
    (void)play_tcp(tc, 0u, 1u);
    slot = active_slot();
    saved = g_rs->free_count;
    CHECK(saved == V380_RTSP_POOL_CHUNKS);
    g_rs->free_count = 0u; /* simulate other clients draining the pool */
    build_au(true, true, 100u);
    publish();
    CHECK(g_rs->clients[slot].active);
    CHECK(!g_rs->clients[slot].track[V380_RTSP_TRACK_VIDEO].keyed);
    CHECK(g_rs->clients[slot].track[V380_RTSP_TRACK_VIDEO].dropped == 1u);
    g_rs->free_count = saved;
    build_au(true, true, 100u);
    publish();
    CHECK(g_rs->clients[slot].active);
    CHECK(g_rs->clients[slot].track[V380_RTSP_TRACK_VIDEO].keyed);
    tc_collect(tc);
    CHECK(tc->len > 0u);
    teardown(tc, 30u);
    tc_close(tc);
    table_is_idle();
    server_stop();
    return 0;
}

/* M5: the audio queue is fixed-size, drops whole frames once full, and never
 * touches the shared video chunk pool. */
static int audio_queue_is_bounded(void)
{
    v380_rtsp_client *c = NULL;
    tclient *tc = &g_tc[0];
    uint32_t slot;
    int sndbuf = 4096;
    server_start(true, true);
    fill_audio();
    tc_open_with_rcvbuf(tc, 4096);
    setup_video_tcp(tc, 0u, 1u);
    CHECK(setup_audio_tcp(tc, 2u, 3u) == 200);
    (void)play_session(tc);
    slot = active_slot();
    c = &g_rs->clients[slot];
    CHECK(setsockopt(c->fd, SOL_SOCKET, SO_SNDBUF, &sndbuf, sizeof(sndbuf)) ==
          0);
    /* Stall TCP sends without ever draining on the client side until the
     * audio ring fills and starts dropping frames. The capture stamps
     * advance a frame at a time so the timeline publishes every frame. */
    uint64_t stamp = capture_ms();
    for (unsigned i = 0;
         (i < 500u) && (c->track[V380_RTSP_TRACK_AUDIO].dropped < 3u); i++) {
        publish_audio_stamped(stamp + ((uint64_t)i * 60u));
    }
    CHECK((c->audio_count > 0u) &&
          (c->audio_count <= V380_RTSP_AUDIO_Q_PACKETS));
    CHECK(c->track[V380_RTSP_TRACK_AUDIO].dropped >= 3u);
    CHECK(g_rs->free_count == V380_RTSP_POOL_CHUNKS);
    tc_close(tc);
    table_is_idle();
    server_stop();
    return 0;
}

/* A short TCP write of an audio slot must resume at the unsent byte: a
 * flush that repeated the whole slot would splice an interleaved header
 * into the previous RTP packet and desynchronize the framing. */
static int audio_partial_write_framing(void)
{
    tclient *tc = &g_tc[0];
    uint32_t slot;
    int sndbuf = 9000; /* leaves a sub-packet remainder at the buffer edge */
    unsigned expected = 0;
    unsigned counted = 0;
    size_t off = 0;
    rtp_pkt p;
    server_start(true, true);
    fill_audio();
    tc_open_with_rcvbuf(tc, 4096);
    setup_video_tcp(tc, 0u, 1u);
    CHECK(setup_audio_tcp(tc, 2u, 3u) == 200);
    (void)play_session(tc);
    slot = active_slot();
    expected = tc->audio_seq;
    CHECK(setsockopt(g_rs->clients[slot].fd, SOL_SOCKET, SO_SNDBUF, &sndbuf,
                     sizeof(sndbuf)) == 0);
    uint64_t stamp = capture_ms();
    for (unsigned i = 0;
         (i < 500u) &&
         (g_rs->clients[slot].track[V380_RTSP_TRACK_AUDIO].dropped < 3u);
         i++) {
        publish_audio_stamped(stamp + ((uint64_t)i * 60u));
    }
    CHECK(g_rs->clients[slot].track[V380_RTSP_TRACK_AUDIO].dropped >= 3u);
    tc->len = 0u; /* nothing before the audio is needed */
    for (uint32_t i = 0;
         (i < WAIT_SLICES) && (g_rs->clients[slot].audio_count > 0u); i++) {
        pump(PUMP_MS);
        tc_collect(tc);
    }
    CHECK(g_rs->clients[slot].audio_count == 0u);
    for (int i = 0; i < 20; i++) { /* the tail still in the socket buffers */
        pump(PUMP_MS);
        tc_collect(tc);
    }
    while (off < tc->len) {
        get_any_frame(tc, &off, &p);
        if (p.channel != 2u) {
            CHECK(p.pt == V380_RTCP_PT_SR); /* a sender report is not audio */
            continue;
        }
        CHECK((p.pt == V380_RTP_PT_PCMA) &&
              (p.len == V380_AUDIO_PACKET_BYTES));
        CHECK((unsigned)p.seq == ((expected + counted) & 0xffffu));
        counted++;
    }
    CHECK((off == tc->len) && (counted > 0u));
    tc_close(tc);
    table_is_idle();
    server_stop();
    return 0;
}

/* A camera session that goes down drops queued media behind any single
 * half-written TCP interleaved frame (so framing is never corrupted) and
 * unkeys the video track, while the RTSP session itself survives. */
static int stream_down_drops_media(void)
{
    tclient *tc = &g_tc[0];
    uint32_t slot;
    int sndbuf = 4096;
    size_t before_bytes;
    size_t off = 0u;
    rtp_pkt p;
    server_start(true, false);
    tc_open_with_rcvbuf(tc, 4096);
    (void)play_tcp(tc, 0u, 1u);
    slot = active_slot();
    CHECK(setsockopt(g_rs->clients[slot].fd, SOL_SOCKET, SO_SNDBUF, &sndbuf,
                     sizeof(sndbuf)) == 0);
    build_au(true, true, 200000u); /* cannot drain into the small buffers */
    publish();
    before_bytes = g_rs->clients[slot].q_bytes;
    CHECK(before_bytes > (size_t)V380_RTP_WIRE_MAX);
    CHECK(g_rs->clients[slot].track[V380_RTSP_TRACK_VIDEO].keyed);
    v380_rtsp_stream_down(g_rs, g_loop, 0u, V380_STREAM_SD);
    CHECK(!g_rs->clients[slot].track[V380_RTSP_TRACK_VIDEO].keyed);
    /* Everything after the in-flight interleaved frame is dropped. */
    CHECK(g_rs->clients[slot].q_bytes < (size_t)V380_RTP_WIRE_MAX);
    CHECK(g_rs->clients[slot].q_count <= 1u);
    CHECK(g_rs->clients[slot].active); /* the session is kept */
    /* Draining the TCP socket completes the in-flight frame cleanly without
     * breaking framing, and a subsequent TEARDOWN still gets 200 OK. */
    for (int i = 0; (i < 50) && (g_rs->clients[slot].q_bytes > 0u); i++) {
        pump(PUMP_MS);
        tc_collect(tc);
    }
    tc_collect(tc);
    CHECK((g_rs->clients[slot].q_count == 0u) &&
          (g_rs->clients[slot].q_bytes == 0u));
    CHECK(!g_rs->clients[slot].want_out);
    while (off < tc->len) {
        get_frame(tc, &off, &p);
    }
    CHECK(off == tc->len);
    tc->len = 0u;
    teardown(tc, 4u);
    tc_close(tc);
    table_is_idle();
    server_stop();
    return 0;
}

/* Parses every byte collected in tc->buf as whole "$" frames or whole RTSP
 * responses, proving that no response was spliced into an interleaved frame. */
static void check_wire_framing(const tclient *tc, unsigned *frames,
                               unsigned *responses)
{
    size_t off = 0u;
    unsigned nf = 0u;
    unsigned nr = 0u;
    while (off < tc->len) {
        if (tc->buf[off] == V380_RTP_MAGIC) {
            CHECKV((tc->len - off) >= V380_RTP_INTERLEAVED_HEADER);
            size_t total = V380_RTP_INTERLEAVED_HEADER +
                           (size_t)v380_rtp_frame_len(tc->buf + off);
            CHECKV(total <= (tc->len - off));
            off += total;
            nf++;
        } else {
            const uint8_t *end =
                find_bytes(tc->buf + off, tc->len - off, "\r\n\r\n");
            CHECKV(end != NULL);
            size_t rlen = (size_t)(end - (tc->buf + off)) + 4u;
            CHECKV((rlen >= 15u) &&
                   (memcmp(tc->buf + off, "RTSP/1.0 ", 9u) == 0));
            off += rlen;
            nr++;
        }
    }
    *frames = nf;
    *responses = nr;
}

/* TEARDOWN discards queued media but finishes a partly written interleaved
 * frame before writing its 200 OK, so the response never lands inside it. */
static int teardown_finishes_inflight_frame(void)
{
    tclient *tc = &g_tc[0];
    uint32_t slot;
    int sndbuf = 4096;
    int bigbuf = 1 << 20;
    unsigned frames = 0u;
    unsigned responses = 0u;
    server_start(true, false);
    tc_open_with_rcvbuf(tc, 4096);
    (void)play_tcp(tc, 0u, 1u);
    slot = active_slot();
    CHECK(setsockopt(g_rs->clients[slot].fd, SOL_SOCKET, SO_SNDBUF, &sndbuf,
                     sizeof(sndbuf)) == 0);
    build_au(true, true, 120000u);
    publish();
    CHECK((g_rs->clients[slot].q_count > 0u) &&
          (g_rs->clients[slot].q_frame_end >
           g_rs->clients[slot].q_first));
    CHECK(setsockopt(g_rs->clients[slot].fd, SOL_SOCKET, SO_SNDBUF, &bigbuf,
                     sizeof(bigbuf)) == 0);
    char req[512];
    (void)snprintf(
        req, sizeof(req),
        "TEARDOWN rtsp://127.0.0.1:%u/cam/front/sd RTSP/1.0\r\nCSeq: 4\r\n"
        "Session: %s\r\n\r\n",
        (unsigned)g_rs->port, tc->session);
    tc_send(tc, req, strlen(req));
    for (int i = 0; (i < 100) && (g_rs->clients[slot].active); i++) {
        pump(PUMP_MS);
    }
    CHECK(active_slots() == 0u);
    tc_collect(tc);
    check_wire_framing(tc, &frames, &responses);
    CHECK((responses == 1u) && (frames >= 1u));
    CHECK(find_bytes(tc->buf, tc->len, "RTSP/1.0 200 OK") != NULL);
    tc_close(tc);
    table_is_idle();
    server_stop();
    return 0;
}

/* A client closed with a control response still queued finishes the
 * in-flight interleaved frame before flushing that response. */
static int close_finishes_inflight_frame(void)
{
    tclient *tc = &g_tc[0];
    uint32_t slot;
    int sndbuf = 4096;
    int bigbuf = 1 << 20;
    char req[512];
    unsigned frames = 0u;
    unsigned responses = 0u;
    server_start(true, false);
    tc_open_with_rcvbuf(tc, 4096);
    (void)play_tcp(tc, 0u, 1u);
    slot = active_slot();
    CHECK(setsockopt(g_rs->clients[slot].fd, SOL_SOCKET, SO_SNDBUF, &sndbuf,
                     sizeof(sndbuf)) == 0);
    build_au(true, true, 120000u);
    publish();
    CHECK(g_rs->clients[slot].q_frame_end > g_rs->clients[slot].q_first);
    (void)snprintf(
        req, sizeof(req),
        "GET_PARAMETER * RTSP/1.0\r\nCSeq: 9\r\nSession: %s\r\n\r\n",
        tc->session);
    tc_send(tc, req, strlen(req));
    /* Refill any socket space freed by ACKs so the request finds the
     * connection blocked mid-frame when its response is queued. */
    build_au(false, false, 30u);
    publish();
    for (int i = 0; (i < 20) && (g_rs->clients[slot].ctrl_len == 0u); i++) {
        pump(PUMP_MS);
    }
    CHECK(g_rs->clients[slot].ctrl_len > 0u);
    CHECK(g_rs->clients[slot].q_frame_end > g_rs->clients[slot].q_first);
    CHECK(setsockopt(g_rs->clients[slot].fd, SOL_SOCKET, SO_SNDBUF, &bigbuf,
                     sizeof(bigbuf)) == 0);
    g_rs->clients[slot].last_activity_ms -= V380_RTSP_SESSION_TIMEOUT_MS;
    fire_timer(slot);
    CHECK(active_slots() == 0u);
    tc_collect(tc);
    check_wire_framing(tc, &frames, &responses);
    CHECK((responses == 1u) && (frames >= 1u));
    CHECK(find_bytes(tc->buf, tc->len, "CSeq: 9\r\n") != NULL);
    tc_close(tc);
    table_is_idle();
    server_stop();
    return 0;
}

/* After a camera restart the playing subscriber resumes only from the new
 * session's keyframe; a P-frame before it is not forwarded. */
static int stream_down_rekeys(void)
{
    tclient *tc = &g_tc[0];
    uint32_t slot;
    rtp_pkt p;
    size_t off = 0;
    server_start(true, false);
    tc_open(tc);
    (void)play_tcp(tc, 0u, 1u);
    slot = active_slot();
    build_au(true, true, 40u);
    publish();
    tc_collect(tc);
    while (off < tc->len) {
        get_frame(tc, &off, &p);
    }
    CHECK(off == tc->len);
    tc->len = 0u;
    v380_rtsp_stream_down(g_rs, g_loop, 0u, V380_STREAM_SD);
    CHECK(!g_rs->clients[slot].track[V380_RTSP_TRACK_VIDEO].keyed);
    build_au(false, false, 40u); /* a P-frame before the new keyframe */
    publish();
    tc_collect(tc);
    CHECK(tc->len == 0u);
    build_au(true, true, 40u);
    publish();
    tc_collect(tc);
    off = 0u;
    while (off < tc->len) {
        get_frame(tc, &off, &p);
    }
    CHECK(off == tc->len);
    teardown(tc, 30u);
    tc_close(tc);
    table_is_idle();
    server_stop();
    return 0;
}

/* M5: back-to-back audio frames never overlap on the 8 kHz RTP timeline, and
 * a stale video backlog drops audio as non-keyframe traffic. */
static int audio_timeline(void)
{
    v380_rtsp_client *c = NULL;
    tclient *tc = &g_tc[0];
    uint32_t slot;
    uint32_t first_ats = 0;
    uint64_t queued_audio = 0;
    uint64_t stamp = 0;
    rtp_pkt p;
    size_t off = 0;
    int sndbuf = 4096;
    server_start(true, true);
    fill_audio();
    tc_open_with_rcvbuf(tc, 4096);
    setup_video_tcp(tc, 0u, 1u);
    CHECK(setup_audio_tcp(tc, 2u, 3u) == 200);
    (void)play_session(tc);
    slot = active_slot();
    c = &g_rs->clients[slot];
    /* Two frames published back-to-back (< 60 ms apart) advance monotonically
     * by 160 samples per packet instead of overlapping. */
    stamp = capture_ms();
    publish_audio_stamped(stamp);
    publish_audio_stamped(stamp);
    tc_collect(tc);
    off = 0u;
    for (unsigned i = 0; i < (2u * AUDIO_PACKETS); i++) {
        get_any_frame(tc, &off, &p);
        if (i == 0u) {
            first_ats = p.ts;
        }
        CHECK((p.channel == 2u) && (p.pt == V380_RTP_PT_PCMA));
        CHECK(p.ts == first_ats + (i * V380_AUDIO_PACKET_BYTES));
    }
    CHECK(off == tc->len);
    tc_drop_frames(tc);
    /* A stale (> 2 s) video backlog drops audio just like video P-frames. */
    CHECK(setsockopt(c->fd, SOL_SOCKET, SO_SNDBUF, &sndbuf, sizeof(sndbuf)) ==
          0);
    build_au(true, true, 200000u);
    publish();
    CHECK(c->q_bytes > 0u);
    c->queued_since_ms -= 3000u;
    queued_audio = c->track[V380_RTSP_TRACK_AUDIO].packets;
    publish_audio_stamped(stamp + 180u);
    CHECK((c->track[V380_RTSP_TRACK_AUDIO].packets == queued_audio) &&
          (c->track[V380_RTSP_TRACK_AUDIO].dropped == 1u));
    tc_close(tc);
    table_is_idle();
    server_stop();
    return 0;
}

/* The run's log capture (assert_log_open below): a test that needs the
 * log to itself hands the lines back to it afterwards. */
static FILE *g_assert_log;

/* M9: the units reach the subscribers with their capture time, not their
 * publish time (RTP/RTCP). A frame the link delivers long after
 * the previous one but stamped one frame later follows one frame later on the
 * timeline, audio takes the video timeline, and a camera session that went
 * down starts a new one. */
static int capture_clock_timeline(void)
{
    tclient *tc = &g_tc[0];
    uint32_t key_ts = 0u;
    rtp_pkt p;
    size_t off = 0;
    uint64_t stamp = capture_ms();
    server_start(true, true);
    fill_audio();
    tc_open(tc);
    setup_video_tcp(tc, 0u, 1u);
    CHECK(setup_audio_tcp(tc, 2u, 3u) == 200);
    (void)play_session(tc);
    CHECK(active_slot() < V380_RTSP_MAX_CLIENTS);
    /* The keyframe anchors the capture clock on the publish clock. */
    build_au(true, true, 120u);
    publish_stamped(stamp);
    tc_collect(tc);
    get_frame(tc, &off, &p);
    key_ts = p.ts;
    tc_drop_frames(tc);
    /* Captured one frame later and delivered at once: one frame later on the
     * timeline, where the publish clock would put it right behind. */
    build_au(false, false, 80u);
    publish_stamped(stamp + 66u);
    tc_collect(tc);
    off = 0u;
    get_frame(tc, &off, &p);
    CHECK((p.channel == 0u) && (p.ts == key_ts + (66u * 90u)));
    tc_drop_frames(tc);
    /* Captured another frame later and delivered 400 ms late (a slow link):
     * still one frame later; the publish clock would have moved the stream. */
    pump(400u);
    build_au(false, false, 80u);
    publish_stamped(stamp + 132u);
    tc_collect(tc);
    off = 0u;
    get_frame(tc, &off, &p);
    CHECK(p.ts == key_ts + (132u * 90u));
    tc_drop_frames(tc);
    /* An audio frame captured 25 ms after the keyframe starts 25 ms after it
     * (8 kHz ticks times 90 compare with 90 kHz ticks times 8). */
    publish_audio_stamped(stamp + 25u);
    tc_collect(tc);
    off = 0u;
    get_any_frame(tc, &off, &p);
    CHECK((p.channel == 2u) && (p.pt == V380_RTP_PT_PCMA));
    {
        int32_t delta = (int32_t)((p.ts * 90u) - (key_ts * 8u) - 18000u);
        CHECK((delta > -800) && (delta < 800));
    }
    tc_drop_frames(tc);
    /* The camera session ends: the timeline is forgotten, and whatever clock
     * the next session brings anchors afresh. */
    v380_rtsp_stream_down(g_rs, g_loop, 0u, V380_STREAM_SD);
    CHECK(!g_rs->timeline[0u][V380_STREAM_SD].anchored);
    build_au(true, true, 120u);
    publish_stamped(stamp + 3600000u);
    CHECK(g_rs->timeline[0u][V380_STREAM_SD].anchored &&
          !g_rs->timeline[0u][V380_STREAM_SD].broken);
    /* An audio frame on the new timeline places audio_next before the
     * pull-down below adds its debt. */
    publish_audio_stamped(stamp + 3600000u + 25u);
    tc_drop_frames(tc);
    /* Every adjustment of the timeline is logged as it happens, with its
     * size: a unit captured 400 ms after that one and published at once
     * leads the publish clock, and the timeline comes down by the excess. */
    FILE *log = tmpfile();
    CHECK(log != NULL);
    v380_log_set_sink(log);
    v380_log_set_level(V380_LOG_INFO);
    build_au(false, false, 80u);
    publish_stamped(stamp + 3600400u);
    v380_log_set_sink(g_assert_log);
    v380_log_set_level(V380_LOG_DEBUG);
    char line[512];
    bool seen = false;
    rewind(log);
    while (fgets(line, sizeof(line), log) != NULL) {
        const char *adj = strstr(line, "reason=pull_down by_ms=");
        long long by_ms = 0;
        if ((adj != NULL) && (sscanf(adj, "reason=pull_down by_ms=%lld",
                                     &by_ms) == 1)) {
            seen = seen || ((strstr(line, "event=timeline_adjusted") != NULL) &&
                            (strstr(line, "camera=front stream=sd") != NULL) &&
                            (by_ms < 0) && (by_ms > -1000));
        }
    }
    (void)fclose(log);
    CHECK(seen);
    CHECK(g_rs->timeline[0u][V380_STREAM_SD].adjust ==
          V380_RTP_TL_ADJUST_NONE); /* logged once, then cleared */
    /* The pull-down made the next audio frame belong before the audio
     * already sent: the timeline drops it whole and the stream counts it,
     * without moving audio_next. */
    uint64_t audio_dropped =
        g_rs->stream_stats[0u][V380_STREAM_SD].audio_dropped;
    uint32_t audio_next = g_rs->timeline[0u][V380_STREAM_SD].audio_next;
    publish_audio_stamped(stamp + 3600000u + 85u);
    CHECK(g_rs->stream_stats[0u][V380_STREAM_SD].audio_dropped ==
          audio_dropped + 1u);
    CHECK(g_rs->timeline[0u][V380_STREAM_SD].audio_next == audio_next);
    tc_close(tc);
    table_is_idle();
    server_stop();
    return 0;
}

/* M6: RTSP drives on_demand demand counts and touch notifications across
 * deferred DESCRIBE, immediate DESCRIBE, SETUP, multiple clients, and close. */
static int demand_and_touch(void)
{
    tclient *a = &g_tc[0];
    tclient *b = &g_tc[1];
    uint32_t slot;
    static const char desc[] =
        "DESCRIBE /cam/front/sd RTSP/1.0\r\nCSeq: 1\r\n\r\n";
    g_last_demand = 0u;
    g_demand_calls = 0u;
    g_touch_calls = 0u;
    server_start(false, false); /* uncached SPS/PPS -> deferred DESCRIBE */
    tc_open(a);
    tc_send(a, desc, strlen(desc));
    slot = wait_active_slot();
    wait_sdp_flag(slot);
    CHECK(g_demand_calls >= 1u);
    CHECK(g_last_demand == 1u);
    CHECK(g_touch_calls == 0u);
    /* Parameter sets arrive -> DESCRIBE completes -> demand drops to 0. */
    g_cam.streams[V380_STREAM_SD].h264.valid = true;
    build_au(true, true, 40u);
    publish();
    CHECK(read_response(a, WAIT_MS) == 200);
    CHECK(g_last_demand == 0u);
    /* Immediate DESCRIBE with cached params triggers a touch. */
    tc_open(b);
    CHECK(tc_request(b, desc) == 200);
    CHECK(g_touch_calls == 1u);
    /* SETUP binds both clients -> demand climbs 1 -> 2, then unwinds 1 -> 0. */
    setup_video_tcp(a, 0u, 1u);
    CHECK(g_last_demand == 1u);
    CHECK(v380_rtsp_stream_clients(g_rs, 0u, V380_STREAM_SD) == 1u);
    setup_video_tcp(b, 0u, 1u);
    CHECK(g_last_demand == 2u);
    CHECK(v380_rtsp_client_count(g_rs) == 2u);
    CHECK(v380_rtsp_stream_clients(g_rs, 0u, V380_STREAM_SD) == 2u);
    teardown(a, 10u);
    CHECK(g_last_demand == 1u);
    teardown(b, 10u);
    CHECK(g_last_demand == 0u);
    CHECK(v380_rtsp_client_count(g_rs) == 0u);
    table_is_idle();
    server_stop();
    return 0;
}

/* M6: on a backlogged two-track TCP session, interleaved video frames,
 * interleaved audio frames, and RTSP control responses never splice into each
 * other: every byte from offset 0 parses cleanly as whole "$" frames or whole
 * RTSP responses. */
static int tcp_framing_under_backlog(void)
{
    tclient *tc = &g_tc[0];
    uint32_t slot;
    int sndbuf = 4096;
    char req[256];
    size_t off = 0u;
    unsigned video_frames = 0u;
    unsigned audio_frames = 0u;
    unsigned responses = 0u;
    server_start(true, true);
    fill_audio();
    tc_open_with_rcvbuf(tc, 4096);
    setup_video_tcp(tc, 0u, 1u);
    CHECK(setup_audio_tcp(tc, 2u, 3u) == 200);
    (void)play_session(tc);
    slot = active_slot();
    CHECK(setsockopt(g_rs->clients[slot].fd, SOL_SOCKET, SO_SNDBUF, &sndbuf,
                     sizeof(sndbuf)) == 0);
    /* Create a partial-write video backlog, then publish audio and queue a
     * keepalive response while the TCP socket is mid-video-frame. */
    build_au(true, true, 120000u);
    publish();
    CHECK(g_rs->clients[slot].q_bytes > 0u);
    publish_audio();
    (void)snprintf(req, sizeof(req),
                   "GET_PARAMETER * RTSP/1.0\r\nCSeq: 9\r\nSession: %s\r\n\r\n",
                   tc->session);
    tc_send(tc, req, strlen(req));
    for (int i = 0; (i < 200) && ((g_rs->clients[slot].q_bytes > 0u) ||
                                  (g_rs->clients[slot].audio_count > 0u) ||
                                  (g_rs->clients[slot].ctrl_len > 0u) ||
                                  (responses == 0u));
         i++) {
        pump(PUMP_MS);
        tc_collect(tc);
        while (off < tc->len) {
            if (tc->buf[off] == V380_RTP_MAGIC) {
                if ((tc->len - off) < V380_RTP_INTERLEAVED_HEADER) {
                    break;
                }
                uint8_t ch = v380_rtp_frame_channel(tc->buf + off);
                size_t total = V380_RTP_INTERLEAVED_HEADER +
                               (size_t)v380_rtp_frame_len(tc->buf + off);
                if (total > (tc->len - off)) {
                    break;
                }
                CHECK((ch == 0u) || (ch == 2u));
                if (ch == 0u) {
                    video_frames++;
                } else {
                    audio_frames++;
                }
                off += total;
            } else {
                const uint8_t *end =
                    find_bytes(tc->buf + off, tc->len - off, "\r\n\r\n");
                if (end == NULL) {
                    break;
                }
                size_t rlen = (size_t)(end - (tc->buf + off)) + 4u;
                CHECK(rlen >= 15u);
                CHECK(memcmp(tc->buf + off, "RTSP/1.0 200 OK", 15u) == 0);
                CHECK(find_bytes(tc->buf + off, rlen, "CSeq: 9\r\n") != NULL);
                responses++;
                off += rlen;
            }
        }
    }
    CHECK(off == tc->len);
    CHECK(video_frames >= 80u);
    CHECK(audio_frames == AUDIO_PACKETS);
    CHECK(responses == 1u);
    tc_close(tc);
    table_is_idle();
    server_stop();
    return 0;
}

/* M6: cumulative server and per-stream RTSP counters survive client close and
 * reflect accepted connections, requests, packets, drops, and bad requests. */
static int server_and_stream_stats(void)
{
    tclient *tc = &g_tc[0];
    uint32_t slot;
    int sndbuf = 4096;
    server_start(true, true);
    fill_audio();
    tc_open_with_rcvbuf(tc, 4096);
    setup_video_tcp(tc, 0u, 1u);
    CHECK(setup_audio_tcp(tc, 2u, 3u) == 200);
    (void)play_session(tc);
    slot = active_slot();
    CHECK(g_rs->stats.connections == 1u);
    CHECK(g_rs->stats.requests == 4u); /* DESCRIBE + 2x SETUP + PLAY */
    build_au(true, true, 120u);
    publish();
    publish_audio();
    CHECK(g_rs->stream_stats[0][V380_STREAM_SD].video_packets > 0u);
    CHECK(g_rs->stream_stats[0][V380_STREAM_SD].audio_packets == AUDIO_PACKETS);
    /* Force a stale backlog to verify video/audio drop counters and slow
     * disconnect counter. */
    CHECK(setsockopt(g_rs->clients[slot].fd, SOL_SOCKET, SO_SNDBUF, &sndbuf,
                     sizeof(sndbuf)) == 0);
    build_au(true, true, 200000u);
    publish();
    g_rs->clients[slot].queued_since_ms -= 3000u;
    build_au(false, false, 120u);
    publish();
    publish_audio();
    CHECK(g_rs->stream_stats[0][V380_STREAM_SD].video_dropped == 1u);
    CHECK(g_rs->stream_stats[0][V380_STREAM_SD].audio_dropped == 1u);
    g_rs->clients[slot].queued_since_ms -= 9000u;
    build_au(true, true, 120u);
    publish();
    CHECK(g_rs->stats.slow_clients == 1u);
    tc_close(tc);
    /* Bad request counter. */
    tc_open(tc);
    CHECK(tc_request(tc, "BADLINE\r\n\r\n") == 400);
    CHECK(g_rs->stats.bad_requests == 1u);
    CHECK(g_rs->stats.connections == 2u);
    tc_close(tc);
    table_is_idle();
    server_stop();
    return 0;
}

/* The server suite never passes invalid arguments on purpose, so an
 * assertion that fires in the service code is a defect in this change:
 * the log is captured (g_assert_log, above) and any assertion failure
 * fails the run. */
static void assert_log_open(void)
{
    g_assert_log = tmpfile(); /* anonymous: removed when closed */
    CHECKV(g_assert_log != NULL);
    v380_log_set_sink(g_assert_log);
    v380_log_set_level(V380_LOG_DEBUG);
}

static void assert_log_check(void)
{
    char line[512];
    unsigned failures = 0;
    rewind(g_assert_log);
    while (fgets(line, sizeof(line), g_assert_log) != NULL) {
        if (strstr(line, "event=assert_failed") != NULL) {
            if (failures == 0u) {
                fprintf(stderr, "assertion failures in the service code:\n");
            }
            fprintf(stderr, "  %s", line);
            failures++;
        }
    }
    (void)fclose(g_assert_log);
    v380_log_set_sink(NULL);
    t_failed += (failures > 0u) ? 1 : 0;
}

int main(void)
{
    assert_log_open();

    RUN(request_flow);
    RUN(error_answers);
    RUN(tcp_play_and_rtcp);
    RUN(keyframe_gets_cached_params);
    RUN(two_clients);
    RUN(udp_transport);
    RUN(rtsp_digest_auth);
    RUN(describe_waits_for_params);
    RUN(udp_resetup_failure_clears_track);
    RUN(describe_pending_second_request);
    RUN(backpressure);
    RUN(pool_shortage_keeps_client);
    RUN(chunk_rollover);
    RUN(chunk_rollover_udp);
    RUN(response_while_backlogged);
    RUN(liveness_and_limits);
    RUN(framing);
    RUN(request_limits);
    RUN(audio_track_offered);
    RUN(two_tracks_tcp);
    RUN(video_only_client_gets_no_audio);
    RUN(two_tracks_udp);
    RUN(audio_queue_is_bounded);
    RUN(audio_partial_write_framing);
    RUN(audio_timeline);
    RUN(capture_clock_timeline);
    RUN(stream_down_drops_media);
    RUN(teardown_finishes_inflight_frame);
    RUN(close_finishes_inflight_frame);
    RUN(stream_down_rekeys);
    RUN(demand_and_touch);
    RUN(tcp_framing_under_backlog);
    RUN(server_and_stream_stats);
    assert_log_check();
    return test_report();
}
