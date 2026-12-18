/* SPDX-License-Identifier: GPL-2.0-only */

/* libFuzzer harness for the RTSP server state machine : drives a real loopback
 * client connection through v380_rtsp_accept, v380_rtsp_on_event, and
 * v380_rtsp_on_timer while publishing synthetic video and audio units between
 * input chunks. The input is split into variable-sized chunks and fed to the
 * client socket as raw RTSP/interleaved bytes, so SETUP/PLAY/TEARDOWN
 * transitions, partial request heads, interleaved channels, transport
 * negotiation, queues, and backpressure are all reachable from a mutated seed
 * corpus. The server is allocated once and reset between inputs so runs stay
 * fast. Inputs are arbitrary bytes; no real camera data is committed. Harness
 * code is exempt from the Power-of-Ten service rules. */

#include "v380/camera.h"
#include "v380/config.h"
#include "v380/frame.h"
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

#define FUZZ_INPUT_MAX 16384u
#define FUZZ_MAX_STEPS 1024
#define FUZZ_SEND_TRIES 64
#define FUZZ_DRAIN_READS 8
#define FUZZ_DRAIN_BYTES 4096
#define FUZZ_AUDIO_PACKETS 3u
#define FUZZ_AU_PAYLOAD 16u

static const uint8_t g_sps[] = {0x67, 0x42, 0xc0, 0x0c, 0xa6};
static const uint8_t g_pps[] = {0x68, 0xc8, 0x42};
static const uint8_t g_pcm[FUZZ_AUDIO_PACKETS * V380_AUDIO_PACKET_BYTES] = {
    0x55, 0xd5, 0x55, 0xd5, 0xaa, 0x80, 0x7f, 0x00,
};

static v380_loop *g_loop;
static v380_rtsp_server g_server;
static v380_rtsp_server *g_rs;
static v380_camera_config g_cam_cfg;
static v380_camera g_cam;
static uint8_t g_au_idr[64];
static uint8_t g_au_slice[32];
static size_t g_au_idr_len;
static size_t g_au_slice_len;
static v380_h264_info g_info_idr;
static v380_h264_info g_info_slice;
static uint64_t g_capture_ms;
static bool g_ready;

static size_t put_nal(uint8_t *out, const uint8_t *nal, size_t n)
{
    out[0] = 0;
    out[1] = 0;
    out[2] = 1;
    (void)memcpy(out + 3, nal, n);
    return 3u + n;
}

static bool build_frames(void)
{
    size_t n = 0;
    n += put_nal(g_au_idr + n, g_sps, sizeof(g_sps));
    n += put_nal(g_au_idr + n, g_pps, sizeof(g_pps));
    g_au_idr[n++] = 0;
    g_au_idr[n++] = 0;
    g_au_idr[n++] = 1;
    g_au_idr[n++] = 0x65u;
    (void)memset(g_au_idr + n, 0x55, FUZZ_AU_PAYLOAD);
    n += FUZZ_AU_PAYLOAD;
    g_au_idr_len = n;
    n = 0;
    g_au_slice[n++] = 0;
    g_au_slice[n++] = 0;
    g_au_slice[n++] = 1;
    g_au_slice[n++] = 0x41u;
    (void)memset(g_au_slice + n, 0xaa, FUZZ_AU_PAYLOAD);
    n += FUZZ_AU_PAYLOAD;
    g_au_slice_len = n;
    return (v380_frame_h264_parse(g_au_idr, g_au_idr_len, &g_info_idr) ==
            V380_FRAME_OK) &&
           (v380_frame_h264_parse(g_au_slice, g_au_slice_len,
                                  &g_info_slice) == V380_FRAME_OK);
}

static void cache_params(v380_camera_stream *st)
{
    (void)memcpy(st->h264.sps, g_sps, sizeof(g_sps));
    st->h264.sps_len = sizeof(g_sps);
    (void)memcpy(st->h264.pps, g_pps, sizeof(g_pps));
    st->h264.pps_len = sizeof(g_pps);
    st->h264.profile_level_id = 0x42c00cu;
    st->h264.valid = true;
}

static void sink_stream_demand(uint32_t camera_index, v380_stream_kind quality,
                               uint32_t demand)
{
    (void)camera_index;
    (void)quality;
    (void)demand;
}

static void sink_stream_touch(uint32_t camera_index, v380_stream_kind quality)
{
    (void)camera_index;
    (void)quality;
}

static const v380_rtsp_sink g_rtsp_sink = {
    .stream_demand = sink_stream_demand,
    .stream_touch = sink_stream_touch,
};

static bool harness_init(void)
{
    if (g_ready) {
        return true;
    }
    v380_log_set_level(V380_LOG_ERROR);
    if (!build_frames()) {
        return false;
    }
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
    for (size_t qi = 0; qi < (size_t)V380_STREAM_COUNT; qi++) {
        v380_camera_stream *st = &g_cam.streams[qi];
        st->configured = true;
        st->state = V380_CAM_STREAMING;
        st->audio_enabled = true;
    }
    /* SD has cached parameter sets; HD waits for a keyframe so DESCRIBE can
     * exercise the pending-SDP path. */
    cache_params(&g_cam.streams[V380_STREAM_SD]);
    v380_server_config srv;
    (void)memset(&srv, 0, sizeof(srv));
    (void)v380_net_ip_parse("127.0.0.1", 9u, &srv.bind_addr);
    srv.rtsp_port = 0u; /* ephemeral loopback listener */
    (void)memcpy(srv.bind, "127.0.0.1", sizeof("127.0.0.1"));
    g_rs = &g_server;
    if (v380_rtsp_init(g_rs, g_loop, &srv, &g_cam, 1u, &g_rtsp_sink) != 0) {
        return false;
    }
    g_capture_ms = 1000000u;
    g_ready = true;
    return true;
}

static void close_all_clients(void)
{
    for (uint32_t i = 0; i < V380_RTSP_MAX_CLIENTS; i++) {
        if (g_rs->clients[i].active) {
            v380_rtsp_on_event(g_rs, i, g_loop, V380_LO_ERROR);
        }
    }
}

static void reset_server(void)
{
    close_all_clients();
    v380_rtsp_stream_down(g_rs, g_loop, 0u, V380_STREAM_SD);
    v380_rtsp_stream_down(g_rs, g_loop, 0u, V380_STREAM_HD);
    g_capture_ms = 1000000u;
}

static void publish_video(bool key, bool hd)
{
    const uint8_t *au = key ? g_au_idr : g_au_slice;
    size_t len = key ? g_au_idr_len : g_au_slice_len;
    const v380_h264_info *info = key ? &g_info_idr : &g_info_slice;
    g_capture_ms += 20u;
    v380_rtsp_publish(g_rs, g_loop, 0u,
                      hd ? V380_STREAM_HD : V380_STREAM_SD, au, len, info,
                      false, g_capture_ms);
}

static void publish_audio(bool hd)
{
    g_capture_ms += 60u;
    v380_rtsp_publish_audio(g_rs, g_loop, 0u,
                            hd ? V380_STREAM_HD : V380_STREAM_SD, g_pcm,
                            FUZZ_AUDIO_PACKETS, g_capture_ms);
}

static void run_action(unsigned selector)
{
    switch (selector % 8u) {
    case 0u:
        publish_video(true, false);
        break;
    case 1u:
        publish_video(false, false);
        break;
    case 2u:
        publish_audio(false);
        break;
    case 3u:
        publish_video(true, true);
        break;
    case 4u:
        publish_audio(true);
        break;
    case 5u:
        v380_rtsp_stream_down(g_rs, g_loop, 0u,
                              ((selector & 8u) != 0u) ? V380_STREAM_HD
                                                      : V380_STREAM_SD);
        break;
    case 6u:
        publish_video(false, true);
        break;
    default:
        publish_video(true, false);
        publish_audio(false);
        break;
    }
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
    if (g_rs->clients[slot].active) {
        v380_rtsp_on_event(g_rs, slot, g_loop, events);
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
        if ((n < 0) && ((errno == EAGAIN) || (errno == EWOULDBLOCK) ||
                        (errno == EINTR))) {
            pump_slot(slot, V380_LO_IN | V380_LO_OUT);
            drain_peer(fd);
            if (!g_rs->clients[slot].active) {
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
    return g_rs->clients[slot].active;
}

static void fire_timer(uint32_t slot)
{
    v380_rtsp_client *c = &g_rs->clients[slot];
    if (!c->active) {
        return;
    }
    if (c->timer >= 0) {
        v380_loop_timer_cancel(g_loop, c->timer);
        c->timer = -1;
    }
    v380_rtsp_on_timer(g_rs, slot, g_loop);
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
    sa.sin_port = htons(g_rs->port);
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
    v380_rtsp_accept(g_rs, g_loop);
    uint32_t slot = V380_RTSP_MAX_CLIENTS;
    for (uint32_t i = 0; i < V380_RTSP_MAX_CLIENTS; i++) {
        if (g_rs->clients[i].active) {
            slot = i;
            break;
        }
    }
    if (slot == V380_RTSP_MAX_CLIENTS) {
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
        run_action(selector);
        if (!g_rs->clients[slot].active) {
            break;
        }
        pos += chunk;
    }
    /* Exercise the sender-report and session-timeout timers on whatever
     * state the input left behind. */
    if (g_rs->clients[slot].active &&
        (g_rs->clients[slot].state == V380_RTSP_CS_PLAYING)) {
        g_rs->clients[slot].sr_due_ms = 0u;
        fire_timer(slot);
    }
    if (g_rs->clients[slot].active) {
        g_rs->clients[slot].last_activity_ms = 0u;
        fire_timer(slot);
    }
    reset_server();
    (void)close(fd);
    return 0;
}
