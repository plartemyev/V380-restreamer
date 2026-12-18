/* SPDX-License-Identifier: GPL-2.0-only */

/* libFuzzer harness for the HTTP/1.1 server : drives a real loopback client
 * through v380_http_accept, v380_http_on_event, and v380_http_on_timer with raw
 * request chunks, covering the head and body parsers, Content-Length and
 * partial reads, and the /healthz, /readyz, /metrics and ONVIF routes. The
 * server is allocated once and reset between inputs so runs stay fast. Inputs
 * are arbitrary bytes; no real camera data is committed. Harness code is exempt
 * from the Power-of-Ten service rules. */

#include "v380/http.h"
#include "v380/log.h"
#include "v380/rtsp.h"

#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

#define FUZZ_INPUT_MAX 65536u
#define FUZZ_MAX_STEPS 2048
#define FUZZ_SEND_TRIES 64
#define FUZZ_DRAIN_READS 16
#define FUZZ_DRAIN_BYTES 16384

static v380_loop *g_loop;
static v380_http_server g_server;
static v380_http_server *g_hs;
static v380_camera_config g_cam_cfg;
static v380_camera g_cam;
static bool g_ready;

static v380_ptz_err sink_ptz_move(uint32_t camera_index, v380_ptz_cmd cmd,
                                  uint32_t stop_ms)
{
    (void)camera_index;
    (void)cmd;
    (void)stop_ms;
    return V380_PTZ_OK;
}

static v380_ptz_err sink_ptz_stop(uint32_t camera_index)
{
    (void)camera_index;
    return V380_PTZ_OK;
}

static const v380_onvif_ptz_sink g_ptz_sink = {
    .move = sink_ptz_move,
    .stop = sink_ptz_stop,
};

static bool harness_init(void)
{
    if (g_ready) {
        return true;
    }
    v380_log_set_level(V380_LOG_ERROR);
    g_loop = v380_loop_new();
    if (g_loop == NULL) {
        return false;
    }
    (void)memset(&g_cam_cfg, 0, sizeof(g_cam_cfg));
    (void)memcpy(g_cam_cfg.name, "front", sizeof("front"));
    g_cam_cfg.id = 1u;
    g_cam_cfg.has_stream[V380_STREAM_SD] = true;
    g_cam_cfg.has_stream[V380_STREAM_HD] = true;
    g_cam_cfg.audio = true;
    (void)memset(&g_cam, 0, sizeof(g_cam));
    g_cam.cfg = &g_cam_cfg;
    g_cam.ptz_cap = true;
    for (size_t qi = 0; qi < (size_t)V380_STREAM_COUNT; qi++) {
        v380_camera_stream *st = &g_cam.streams[qi];
        st->configured = true;
        st->state = V380_CAM_STREAMING;
        st->audio_enabled = true;
        st->stats.stream_ups = 1u;
    }
    static const uint8_t sps[] = {0x67, 0x42, 0xc0, 0x0c, 0xa6};
    static const uint8_t pps[] = {0x68, 0xc8, 0x42};
    (void)memcpy(g_cam.streams[V380_STREAM_SD].h264.sps, sps, sizeof(sps));
    g_cam.streams[V380_STREAM_SD].h264.sps_len = sizeof(sps);
    (void)memcpy(g_cam.streams[V380_STREAM_SD].h264.pps, pps, sizeof(pps));
    g_cam.streams[V380_STREAM_SD].h264.pps_len = sizeof(pps);
    g_cam.streams[V380_STREAM_SD].h264.profile_level_id = 0x42c00cu;
    g_cam.streams[V380_STREAM_SD].h264.valid = true;
    v380_server_config srv;
    (void)memset(&srv, 0, sizeof(srv));
    (void)v380_net_ip_parse("127.0.0.1", 9u, &srv.bind_addr);
    (void)v380_net_ip_parse("127.0.0.1", 9u, &srv.http_bind_addr);
    srv.http_port = 0u; /* ephemeral loopback listener */
    srv.rtsp_port = 8554u;
    (void)memcpy(srv.bind, "127.0.0.1", sizeof("127.0.0.1"));
    (void)memcpy(srv.http_bind, "127.0.0.1", sizeof("127.0.0.1"));
    g_hs = &g_server;
    if (v380_http_init(g_hs, g_loop, &srv, &g_cam, 1u, NULL, &g_ptz_sink) !=
        0) {
        return false;
    }
    g_ready = true;
    return true;
}

static void close_all_clients(void)
{
    for (uint32_t i = 0; i < V380_HTTP_MAX_CLIENTS; i++) {
        if (g_hs->clients[i].active) {
            v380_http_on_event(g_hs, i, g_loop, V380_LO_ERROR);
        }
    }
}

static void reset_server(void)
{
    close_all_clients();
}

static void drain_peer(int fd)
{
    uint8_t sink[FUZZ_DRAIN_BYTES];
    for (int i = 0; i < FUZZ_DRAIN_READS; i++) {
        if (recv(fd, sink, sizeof(sink), MSG_DONTWAIT) <= 0) {
            return;
        }
    }
}

static void pump_slot(uint32_t slot, uint32_t events)
{
    if (g_hs->clients[slot].active) {
        v380_http_on_event(g_hs, slot, g_loop, events);
    }
}

/* Sends one chunk to the client socket and services the server both while
 * the socket is full and after the chunk arrived. Returns false once the
 * server closed the connection. */
static bool send_chunk(uint32_t slot, int fd, const uint8_t *data, size_t len)
{
    size_t off = 0u;
    for (int tries = 0; (tries < FUZZ_SEND_TRIES) && (off < len); tries++) {
        ssize_t n =
            send(fd, data + off, len - off, MSG_DONTWAIT | MSG_NOSIGNAL);
        if (n > 0) {
            off += (size_t)n;
            continue;
        }
        if ((n < 0) &&
            ((errno == EAGAIN) || (errno == EWOULDBLOCK) || (errno == EINTR))) {
            pump_slot(slot, V380_LO_IN | V380_LO_OUT);
            drain_peer(fd);
            if (!g_hs->clients[slot].active) {
                return false;
            }
            continue;
        }
        return false;
    }
    if (off < len) {
        return false;
    }
    pump_slot(slot, V380_LO_IN | V380_LO_OUT);
    drain_peer(fd);
    /* Flush any response that did not fit in the socket buffer. */
    for (int i = 0; (i < FUZZ_SEND_TRIES) && g_hs->clients[slot].active &&
                    g_hs->clients[slot].sending;
         i++) {
        pump_slot(slot, V380_LO_OUT);
        drain_peer(fd);
    }
    return g_hs->clients[slot].active;
}

static void fire_timer(uint32_t slot)
{
    v380_http_client *c = &g_hs->clients[slot];
    if (!c->active) {
        return;
    }
    if (c->timer >= 0) {
        v380_loop_timer_cancel(g_loop, c->timer);
        c->timer = -1;
    }
    v380_http_on_timer(g_hs, slot, g_loop);
}

static int open_client(uint32_t *slot_out)
{
    int fd = socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0);
    if (fd < 0) {
        return -1;
    }
    struct sockaddr_in sa;
    (void)memset(&sa, 0, sizeof(sa));
    sa.sin_family = AF_INET;
    sa.sin_port = htons(g_hs->port);
    sa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    if (connect(fd, (const struct sockaddr *)&sa, sizeof(sa)) != 0) {
        (void)close(fd);
        return -1;
    }
    int fl = fcntl(fd, F_GETFL, 0);
    if ((fl < 0) || (fcntl(fd, F_SETFL, fl | O_NONBLOCK) != 0)) {
        (void)close(fd);
        return -1;
    }
    v380_http_accept(g_hs, g_loop);
    uint32_t slot = V380_HTTP_MAX_CLIENTS;
    for (uint32_t i = 0; i < V380_HTTP_MAX_CLIENTS; i++) {
        if (g_hs->clients[i].active) {
            slot = i;
            break;
        }
    }
    if (slot == V380_HTTP_MAX_CLIENTS) {
        (void)close(fd);
        return -1;
    }
    *slot_out = slot;
    return fd;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    if ((data == NULL) || (size == 0u) || !harness_init()) {
        return 0;
    }
    reset_server();
    if (size > FUZZ_INPUT_MAX) {
        size = FUZZ_INPUT_MAX;
    }
    uint32_t slot = 0u;
    int fd = open_client(&slot);
    if (fd < 0) {
        return 0;
    }
    size_t pos = 0u;
    for (int step = 0; (step < FUZZ_MAX_STEPS) && (pos < size); step++) {
        uint8_t selector = data[pos];
        size_t chunk = 1u + ((size_t)selector % 64u);
        if (chunk > (size - pos)) {
            chunk = size - pos;
        }
        if (!send_chunk(slot, fd, data + pos, chunk)) {
            break;
        }
        if ((selector % 16u) == 0u) {
            /* Occasionally let a queued drain or request timer fire. */
            fire_timer(slot);
        }
        if (!g_hs->clients[slot].active) {
            break;
        }
        pos += chunk;
    }
    if (g_hs->clients[slot].active) {
        fire_timer(slot);
    }
    reset_server();
    (void)close(fd);
    return 0;
}
