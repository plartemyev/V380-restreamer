/* SPDX-License-Identifier: GPL-2.0-only */

/* Unit tests for the HTTP/1.1 parser and loopback server (/healthz, /readyz,
 * /metrics, ONVIF SOAP POST, error codes) (PLAN.md sections 12.1, 15, 17). */

#include "test_util.h"
#include "v380/http.h"
#include "v380/service.h"

#include <arpa/inet.h>
#include <netinet/in.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <unistd.h>

static v380_loop *g_loop;
static v380_http_server g_hs;
static v380_camera_config g_cfg;
static v380_camera g_cam;
static v380_ptz_cmd g_last_ptz_cmd = V380_PTZ_STOP;
static unsigned g_ptz_calls = 0u;

void v380_service_dispatch(v380_loop_kind kind, uint32_t id, uint32_t events)
{
    switch (kind) {
    case V380_LK_HTTP_LISTENER:
        v380_http_accept(&g_hs, g_loop);
        break;
    case V380_LK_HTTP_CLIENT:
        v380_http_on_event(&g_hs, id, g_loop, events);
        break;
    case V380_LK_HTTP_TIMER:
        v380_http_on_timer(&g_hs, id, g_loop);
        break;
    case V380_LK_TIMER:
        v380_loop_stop(g_loop);
        break;
    default:
        break;
    }
}

void v380_service_stream_demand(uint32_t camera_index,
                                v380_stream_kind quality, uint32_t demand)
{
    (void)camera_index;
    (void)quality;
    (void)demand;
}

void v380_service_stream_touch(uint32_t camera_index,
                               v380_stream_kind quality)
{
    (void)camera_index;
    (void)quality;
}

v380_ptz_err v380_service_ptz_move(uint32_t camera_index, v380_ptz_cmd cmd,
                                   uint32_t stop_ms)
{
    (void)camera_index;
    (void)stop_ms;
    g_last_ptz_cmd = cmd;
    g_ptz_calls++;
    return V380_PTZ_OK;
}

v380_ptz_err v380_service_ptz_stop(uint32_t camera_index)
{
    (void)camera_index;
    g_last_ptz_cmd = V380_PTZ_STOP;
    g_ptz_calls++;
    return V380_PTZ_OK;
}

static int head_parser_cases(void)
{
    v380_http_req r;
    static const char get_req[] =
        "GET /metrics?foo=1 HTTP/1.1\r\nHost: 192.0.2.5:8080\r\n\r\n";
    CHECK(v380_http_parse_head(get_req, strlen(get_req), &r) ==
          V380_HTTP_PARSE_OK);
    CHECK(r.method == V380_HTTP_M_GET);
    CHECK(strcmp(r.path, "/metrics") == 0);
    CHECK(strcmp(r.host, "192.0.2.5") == 0);
    CHECK(r.content_length == 0u);

    static const char chunked[] =
        "POST /onvif/device_service HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n";
    CHECK(v380_http_parse_head(chunked, strlen(chunked), &r) ==
          V380_HTTP_PARSE_CHUNKED);

    static const char huge[] =
        "POST /onvif/device_service HTTP/1.1\r\nContent-Length: 999999\r\n\r\n";
    CHECK(v380_http_parse_head(huge, strlen(huge), &r) ==
          V380_HTTP_PARSE_TOO_LARGE);

    static const char dup_cl[] =
        "POST /onvif/device_service HTTP/1.1\r\nContent-Length: 1\r\n"
        "Content-Length: 1\r\n\r\n";
    CHECK(v380_http_parse_head(dup_cl, strlen(dup_cl), &r) ==
          V380_HTTP_PARSE_BAD);

    static const char partial[] = "GET /healthz HTTP/1.1\r\nHost: a";
    CHECK(v380_http_parse_head(partial, strlen(partial), &r) ==
          V380_HTTP_PARSE_PARTIAL);

    static const char bad_nul[] = "GET /healthz\0 HTTP/1.1\r\n\r\n";
    CHECK(v380_http_parse_head(bad_nul, sizeof(bad_nul) - 1u, &r) ==
          V380_HTTP_PARSE_BAD);

    static const char soap_post[] =
        "POST /onvif/ptz_service HTTP/1.1\r\nHost: a\r\n"
        "Content-Type: Application/SOAP+XML; charset=utf-8\r\n"
        "Content-Length: 4\r\n\r\n";
    CHECK(v380_http_parse_head(soap_post, strlen(soap_post), &r) ==
          V380_HTTP_PARSE_OK);
    CHECK(r.soap_content_type);
    static const char plain_post[] =
        "POST /onvif/ptz_service HTTP/1.1\r\nHost: a\r\n"
        "Content-Type: text/plain\r\nContent-Length: 4\r\n\r\n";
    CHECK(v380_http_parse_head(plain_post, strlen(plain_post), &r) ==
          V380_HTTP_PARSE_OK);
    CHECK(!r.soap_content_type);
    static const char xml_post[] =
        "POST /onvif/device_service HTTP/1.1\r\nHost: a\r\n"
        "Content-Type: text/xml\r\nContent-Length: 4\r\n\r\n";
    CHECK(v380_http_parse_head(xml_post, strlen(xml_post), &r) ==
          V380_HTTP_PARSE_OK);
    CHECK(!r.soap_content_type);
    return 0;
}

static void pump(uint32_t ms)
{
    int h = v380_loop_timer(g_loop, ms, V380_LK_TIMER, 0u, 0u);
    CHECKV(h >= 0);
    CHECKV(v380_loop_run(g_loop) == 0);
}

static int http_exchange(const char *raw_req, char *resp, size_t cap)
{
    int fd = socket(AF_INET, SOCK_STREAM, 0);
    CHECK(fd >= 0);
    struct sockaddr_in sa;
    (void)memset(&sa, 0, sizeof(sa));
    sa.sin_family = AF_INET;
    sa.sin_port = htons(g_hs.port);
    sa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    CHECK(connect(fd, (const struct sockaddr *)&sa, sizeof(sa)) == 0);
    size_t slen = strlen(raw_req);
    CHECK(send(fd, raw_req, slen, 0) == (ssize_t)slen);
    size_t got = 0u;
    for (int i = 0; i < 40; i++) {
        pump(15u);
        ssize_t n = recv(fd, resp + got, cap - 1u - got, MSG_DONTWAIT);
        if (n > 0) {
            got += (size_t)n;
        } else if (n == 0) {
            break;
        }
    }
    resp[got] = '\0';
    (void)close(fd);
    return (got >= 12u) ? atoi(resp + 9) : -1;
}

static int loopback_endpoints(void)
{
    v380_server_config scfg;
    (void)memset(&scfg, 0, sizeof(scfg));
    scfg.bind_net = htonl(INADDR_LOOPBACK);
    scfg.http_port = 0u;
    scfg.rtsp_port = 8554u;
    (void)snprintf(scfg.bind, sizeof(scfg.bind), "127.0.0.1");

    (void)memset(&g_cfg, 0, sizeof(g_cfg));
    (void)memset(&g_cam, 0, sizeof(g_cam));
    (void)snprintf(g_cfg.name, sizeof(g_cfg.name), "front");
    g_cfg.id = 987654u; /* must never appear in /metrics */
    g_cfg.has_stream[V380_STREAM_SD] = true;
    g_cfg.audio = true;
    g_cam.cfg = &g_cfg;
    g_cam.ptz_cap = true;
    g_cam.streams[V380_STREAM_SD].configured = true;
    g_cam.streams[V380_STREAM_SD].state = V380_CAM_IDLE;
    g_cam.streams[V380_STREAM_SD].stats.video_frames = 42u;

    g_loop = v380_loop_new();
    CHECK(g_loop != NULL);
    CHECK(v380_http_init(&g_hs, g_loop, &scfg, &g_cam, 1u, NULL) == 0);
    CHECK(g_hs.port > 0u);

    char resp[16384];
    CHECK(http_exchange("GET /healthz HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n",
                        resp, sizeof(resp)) == 200);
    CHECK(strstr(resp, "\r\n\r\nok\n") != NULL);

    /* Not streaming yet -> /readyz returns 503. */
    CHECK(http_exchange("GET /readyz HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n",
                        resp, sizeof(resp)) == 503);
    CHECK(strstr(resp, "not ready") != NULL);

    /* Streaming -> /readyz returns 200. */
    g_cam.streams[V380_STREAM_SD].state = V380_CAM_STREAMING;
    CHECK(http_exchange("GET /readyz HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n",
                        resp, sizeof(resp)) == 200);

    /* /metrics exposes camera name labels, never device IDs. */
    CHECK(http_exchange("GET /metrics HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n",
                        resp, sizeof(resp)) == 200);
    CHECK(strstr(resp, "v380_camera_video_frames_total{camera=\"front\",stream=\"sd\"} 42\n") !=
          NULL);
    CHECK(strstr(resp, "987654") == NULL);

    /* ONVIF POST reaches ONVIF/PTZ handler. */
    static const char soap[] =
        "<?xml version=\"1.0\"?><s:Envelope "
        "xmlns:s=\"http://www.w3.org/2003/05/soap-envelope\"><s:Body>"
        "<tptz:ContinuousMove><tptz:ProfileToken>front_sd</tptz:ProfileToken>"
        "<tptz:Velocity><tt:PanTilt x=\"0\" y=\"-0.8\"/></tptz:Velocity>"
        "</tptz:ContinuousMove></s:Body></s:Envelope>";
    char post[1024];
    /* A browser simple-request CSRF (text/plain or no Content-Type) is
     * rejected before the SOAP dispatcher runs. */
    CHECK(http_exchange("POST /onvif/ptz_service HTTP/1.1\r\n"
                        "Host: 127.0.0.1\r\nContent-Length: 0\r\n\r\n",
                        resp, sizeof(resp)) == 415);
    CHECK(g_ptz_calls == 0u);
    CHECK(http_exchange("POST /onvif/ptz_service HTTP/1.1\r\n"
                        "Host: 127.0.0.1\r\nContent-Type: text/plain\r\n"
                        "Content-Length: 0\r\n\r\n",
                        resp, sizeof(resp)) == 415);
    CHECK(g_ptz_calls == 0u);
    (void)snprintf(
        post, sizeof(post),
        "POST /onvif/ptz_service HTTP/1.1\r\nHost: 127.0.0.1\r\n"
        "Content-Type: application/soap+xml; charset=utf-8\r\n"
        "Content-Length: %zu\r\n\r\n%s",
        strlen(soap), soap);
    CHECK(http_exchange(post, resp, sizeof(resp)) == 200);
    CHECK((g_ptz_calls == 1u) && (g_last_ptz_cmd == V380_PTZ_DOWN));

    /* Unknown path -> 404; wrong method -> 405; chunked -> 501. */
    CHECK(http_exchange("GET /nope HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n",
                        resp, sizeof(resp)) == 404);
    CHECK(http_exchange("POST /healthz HTTP/1.1\r\nContent-Length: 0\r\n\r\n",
                        resp, sizeof(resp)) == 405);
    CHECK(http_exchange("POST /onvif/device_service HTTP/1.1\r\n"
                        "Transfer-Encoding: chunked\r\n\r\n",
                        resp, sizeof(resp)) == 501);

    /* A single peer cannot occupy more than V380_HTTP_MAX_PER_IP slots. */
    int held[V380_HTTP_MAX_PER_IP];
    for (uint32_t i = 0u; i < V380_HTTP_MAX_PER_IP; i++) {
        held[i] = socket(AF_INET, SOCK_STREAM, 0);
        CHECK(held[i] >= 0);
        struct sockaddr_in sa;
        (void)memset(&sa, 0, sizeof(sa));
        sa.sin_family = AF_INET;
        sa.sin_port = htons(g_hs.port);
        sa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        CHECK(connect(held[i], (const struct sockaddr *)&sa, sizeof(sa)) == 0);
    }
    pump(20u); /* one accept wake takes all 16 connections */
    int extra = socket(AF_INET, SOCK_STREAM, 0);
    CHECK(extra >= 0);
    struct sockaddr_in sa;
    (void)memset(&sa, 0, sizeof(sa));
    sa.sin_family = AF_INET;
    sa.sin_port = htons(g_hs.port);
    sa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    CHECK(connect(extra, (const struct sockaddr *)&sa, sizeof(sa)) == 0);
    pump(20u);
    CHECK((g_hs.stats.rejected_ip == 1u) && (g_hs.stats.rejected_full == 0u));
    (void)close(extra);
    for (uint32_t i = 0u; i < V380_HTTP_MAX_PER_IP; i++) {
        (void)close(held[i]);
    }
    pump(20u); /* let the server see the disconnects */

    v380_http_shutdown(&g_hs, g_loop);
    v380_loop_free(g_loop);
    return 0;
}

int main(void)
{
    RUN(head_parser_cases);
    RUN(loopback_endpoints);
    return test_report();
}
