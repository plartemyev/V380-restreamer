/* SPDX-License-Identifier: GPL-2.0-only */

/* Unit tests for the HTTP/1.1 parser and loopback server (/healthz, /readyz,
 * /metrics, ONVIF SOAP POST, error codes) (PLAN.md sections 12.1, 15, 17). */

#include "test_util.h"
#include "v380/http.h"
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
    static const char auth_get[] =
        "GET /healthz HTTP/1.1\r\nHost: a\r\n"
        "Authorization: Digest username=\"v380\", realm=\"r\"\r\n\r\n";
    CHECK(v380_http_parse_head(auth_get, strlen(auth_get), &r) ==
          V380_HTTP_PARSE_OK);
    CHECK(r.has_authorization);
    CHECK(strcmp(r.authorization, "Digest username=\"v380\", realm=\"r\"") ==
          0);
    static const char dup_auth[] =
        "GET /healthz HTTP/1.1\r\nHost: a\r\nAuthorization: Digest x\r\n"
        "Authorization: Digest y\r\n\r\n";
    CHECK(v380_http_parse_head(dup_auth, strlen(dup_auth), &r) ==
          V380_HTTP_PARSE_BAD);
    static const char v6_host[] =
        "GET /healthz HTTP/1.1\r\nHost: [2001:db8::1]:8080\r\n\r\n";
    CHECK(v380_http_parse_head(v6_host, strlen(v6_host), &r) ==
          V380_HTTP_PARSE_OK);
    CHECK(strcmp(r.host, "2001:db8::1") == 0);
    static const char v6_loop[] =
        "GET /healthz HTTP/1.1\r\nHost: [::1]\r\n\r\n";
    CHECK(v380_http_parse_head(v6_loop, strlen(v6_loop), &r) ==
          V380_HTTP_PARSE_OK);
    CHECK(strcmp(r.host, "::1") == 0);
    static const char v6_bad[] = "GET /healthz HTTP/1.1\r\nHost: [::1\r\n\r\n";
    CHECK(v380_http_parse_head(v6_bad, strlen(v6_bad), &r) ==
          V380_HTTP_PARSE_OK);
    CHECK(r.host[0] == '\0');
    static const char v6_junk[] =
        "GET /healthz HTTP/1.1\r\nHost: [::1]junk\r\n\r\n";
    CHECK(v380_http_parse_head(v6_junk, strlen(v6_junk), &r) ==
          V380_HTTP_PARSE_OK);
    CHECK(r.host[0] == '\0');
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

static void http_digest_header(const char *method, const char *uri,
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
    (void)snprintf(buf, sizeof(buf), "%s:%s:00000001:cnonce1:auth:%s", ha1,
                   nonce, ha2);
    md5_hex(buf, resp);
    (void)snprintf(out, cap,
                   "Digest username=\"v380\", realm=\"%s\", nonce=\"%s\", "
                   "uri=\"%s\", qop=auth, nc=00000001, cnonce=\"cnonce1\", "
                   "response=\"%s\", algorithm=MD5",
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

static int loopback_endpoints(void)
{
    v380_server_config scfg;
    (void)memset(&scfg, 0, sizeof(scfg));
    /* The HTTP listener must use http_bind, not the RTSP bind address. */
    CHECK(v380_net_ip_parse("192.0.2.1", 9u, &scfg.bind_addr));
    CHECK(v380_net_ip_parse("127.0.0.1", 9u, &scfg.http_bind_addr));
    scfg.http_port = 0u;
    scfg.rtsp_port = 8554u;
    (void)snprintf(scfg.bind, sizeof(scfg.bind), "192.0.2.1");
    (void)snprintf(scfg.http_bind, sizeof(scfg.http_bind), "127.0.0.1");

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
    CHECK(http_exchange("GET /healthz HTTP/1.1\r\nHost: localhost\r\n\r\n",
                        resp, sizeof(resp)) == 200);
    /* DNS-rebinding guard: missing or foreign Host headers are rejected. */
    CHECK(http_exchange("GET /healthz HTTP/1.1\r\n\r\n", resp, sizeof(resp)) ==
          400);
    CHECK(http_exchange("GET /healthz HTTP/1.1\r\nHost: evil.example\r\n\r\n",
                        resp, sizeof(resp)) == 403);
    CHECK(http_exchange("GET /metrics HTTP/1.1\r\nHost: evil.example:8080\r\n"
                        "\r\n",
                        resp, sizeof(resp)) == 403);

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

    /* ONVIF actions are bound to their service endpoint. */
    (void)snprintf(
        post, sizeof(post),
        "POST /onvif/device_service HTTP/1.1\r\nHost: 127.0.0.1\r\n"
        "Content-Type: application/soap+xml; charset=utf-8\r\n"
        "Content-Length: %zu\r\n\r\n%s",
        strlen(soap), soap);
    CHECK(http_exchange(post, resp, sizeof(resp)) == 400);
    CHECK(strstr(resp, "ActionNotSupported") != NULL);
    CHECK(g_ptz_calls == 1u);
    static const char device_soap[] =
        "<?xml version=\"1.0\"?><s:Envelope "
        "xmlns:s=\"http://www.w3.org/2003/05/soap-envelope\"><s:Body>"
        "<tds:GetDeviceInformation/></s:Body></s:Envelope>";
    (void)snprintf(
        post, sizeof(post),
        "POST /onvif/ptz_service HTTP/1.1\r\nHost: 127.0.0.1\r\n"
        "Content-Type: application/soap+xml; charset=utf-8\r\n"
        "Content-Length: %zu\r\n\r\n%s",
        strlen(device_soap), device_soap);
    CHECK(http_exchange(post, resp, sizeof(resp)) == 400);
    CHECK(strstr(resp, "ActionNotSupported") != NULL);

    /* The media endpoint still accepts its own actions. */
    static const char media_soap[] =
        "<?xml version=\"1.0\"?><s:Envelope "
        "xmlns:s=\"http://www.w3.org/2003/05/soap-envelope\"><s:Body>"
        "<trt:GetProfiles/></s:Body></s:Envelope>";
    (void)snprintf(
        post, sizeof(post),
        "POST /onvif/media_service HTTP/1.1\r\nHost: 127.0.0.1\r\n"
        "Content-Type: application/soap+xml; charset=utf-8\r\n"
        "Content-Length: %zu\r\n\r\n%s",
        strlen(media_soap), media_soap);
    CHECK(http_exchange(post, resp, sizeof(resp)) == 200);
    CHECK(strstr(resp, "GetProfilesResponse") != NULL);

    /* Unknown path -> 404; wrong method -> 405; chunked -> 501. */
    CHECK(http_exchange("GET /nope HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n",
                        resp, sizeof(resp)) == 404);
    CHECK(http_exchange("POST /healthz HTTP/1.1\r\nHost: 127.0.0.1\r\n"
                        "Content-Length: 0\r\n\r\n",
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

static int http_digest_auth(void)
{
    v380_server_config scfg;
    (void)memset(&scfg, 0, sizeof(scfg));
    CHECK(v380_net_ip_parse("127.0.0.1", 9u, &scfg.bind_addr));
    CHECK(v380_net_ip_parse("127.0.0.1", 9u, &scfg.http_bind_addr));
    scfg.http_port = 0u;
    scfg.rtsp_port = 8554u;
    (void)snprintf(scfg.bind, sizeof(scfg.bind), "127.0.0.1");
    (void)snprintf(scfg.http_bind, sizeof(scfg.http_bind), "127.0.0.1");
    (void)snprintf(scfg.auth_user, sizeof(scfg.auth_user), "v380");
    (void)snprintf(scfg.auth_password, sizeof(scfg.auth_password), "secret");
    scfg.auth_password_len = 6u;

    (void)memset(&g_cfg, 0, sizeof(g_cfg));
    (void)memset(&g_cam, 0, sizeof(g_cam));
    (void)snprintf(g_cfg.name, sizeof(g_cfg.name), "front");
    g_cfg.has_stream[V380_STREAM_SD] = true;
    g_cfg.audio = true;
    g_cam.cfg = &g_cfg;
    g_cam.ptz_cap = true;
    g_cam.streams[V380_STREAM_SD].configured = true;
    g_cam.streams[V380_STREAM_SD].state = V380_CAM_STREAMING;
    g_ptz_calls = 0u;

    g_loop = v380_loop_new();
    CHECK(g_loop != NULL);
    CHECK(v380_http_init(&g_hs, g_loop, &scfg, &g_cam, 1u, NULL) == 0);
    char resp[16384];
    CHECK(http_exchange("GET /healthz HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n",
                        resp, sizeof(resp)) == 401);
    CHECK(strstr(resp, "WWW-Authenticate: Digest realm=\"v380-restreamer\"") !=
          NULL);
    CHECK(strstr(resp, "qop=\"auth\"") != NULL);
    CHECK(strstr(resp, "algorithm=MD5") != NULL);
    char nonce[33];
    extract_nonce(resp, nonce);
    char auth_hdr[V380_DIGEST_HEADER_MAX];
    http_digest_header("GET", "/healthz", nonce, "secret", auth_hdr,
                       sizeof(auth_hdr));
    char req[1024];
    (void)snprintf(req, sizeof(req),
                   "GET /healthz HTTP/1.1\r\nHost: 127.0.0.1\r\n"
                   "Authorization: %s\r\n\r\n",
                   auth_hdr);
    CHECK(http_exchange(req, resp, sizeof(resp)) == 200);
    CHECK(strstr(resp, "\r\n\r\nok\n") != NULL);
    http_digest_header("GET", "/healthz", nonce, "wrong", auth_hdr,
                       sizeof(auth_hdr));
    (void)snprintf(req, sizeof(req),
                   "GET /healthz HTTP/1.1\r\nHost: 127.0.0.1\r\n"
                   "Authorization: %s\r\n\r\n",
                   auth_hdr);
    CHECK(http_exchange(req, resp, sizeof(resp)) == 401);

    /* ONVIF is protected too: no request reaches the PTZ dispatcher. */
    static const char soap_post[] =
        "POST /onvif/ptz_service HTTP/1.1\r\nHost: 127.0.0.1\r\n"
        "Content-Type: application/soap+xml\r\nContent-Length: 0\r\n\r\n";
    CHECK(http_exchange(soap_post, resp, sizeof(resp)) == 401);
    CHECK(g_ptz_calls == 0u);
    http_digest_header("POST", "/onvif/ptz_service", nonce, "secret", auth_hdr,
                       sizeof(auth_hdr));
    (void)snprintf(req, sizeof(req),
                   "POST /onvif/ptz_service HTTP/1.1\r\nHost: 127.0.0.1\r\n"
                   "Authorization: %s\r\nContent-Type: application/soap+xml\r\n"
                   "Content-Length: 0\r\n\r\n",
                   auth_hdr);
    CHECK(http_exchange(req, resp, sizeof(resp)) == 400);
    CHECK(g_ptz_calls == 0u); /* reached ONVIF, which rejects empty XML */

    v380_http_shutdown(&g_hs, g_loop);
    v380_loop_free(g_loop);
    return 0;
}

/* An early parse-error response must not be lost to a TCP reset caused by
 * closing the socket while a large unread request body is still queued. */
static int early_error_drains_input(void)
{
    v380_server_config scfg;
    (void)memset(&scfg, 0, sizeof(scfg));
    CHECK(v380_net_ip_parse("127.0.0.1", 9u, &scfg.bind_addr));
    CHECK(v380_net_ip_parse("127.0.0.1", 9u, &scfg.http_bind_addr));
    scfg.http_port = 0u;
    scfg.rtsp_port = 8554u;
    (void)snprintf(scfg.bind, sizeof(scfg.bind), "127.0.0.1");
    (void)snprintf(scfg.http_bind, sizeof(scfg.http_bind), "127.0.0.1");

    (void)memset(&g_cfg, 0, sizeof(g_cfg));
    (void)memset(&g_cam, 0, sizeof(g_cam));
    (void)snprintf(g_cfg.name, sizeof(g_cfg.name), "front");
    g_cfg.has_stream[V380_STREAM_SD] = true;
    g_cam.cfg = &g_cfg;
    g_cam.streams[V380_STREAM_SD].configured = true;

    g_loop = v380_loop_new();
    CHECK(g_loop != NULL);
    CHECK(v380_http_init(&g_hs, g_loop, &scfg, &g_cam, 1u, NULL) == 0);
    int big = 1 << 20;
    CHECK(setsockopt(g_hs.lfd, SOL_SOCKET, SO_RCVBUF, &big, sizeof(big)) == 0);

    int fd = socket(AF_INET, SOCK_STREAM, 0);
    CHECK(fd >= 0);
    CHECK(setsockopt(fd, SOL_SOCKET, SO_SNDBUF, &big, sizeof(big)) == 0);
    struct sockaddr_in sa;
    (void)memset(&sa, 0, sizeof(sa));
    sa.sin_family = AF_INET;
    sa.sin_port = htons(g_hs.port);
    sa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    CHECK(connect(fd, (const struct sockaddr *)&sa, sizeof(sa)) == 0);
    pump(20u);

    static const char head[] =
        "POST /onvif/device_service HTTP/1.1\r\nHost: 127.0.0.1\r\n"
        "Transfer-Encoding: chunked\r\n\r\n";
    static char body[200000];
    (void)memset(body, 'x', sizeof(body));
    size_t sent = 0u;
    size_t head_len = sizeof(head) - 1u;
    for (size_t i = 0u; (i < 2000u) && (sent < head_len); i++) {
        ssize_t n = send(fd, head + sent, head_len - sent, MSG_NOSIGNAL);
        CHECK(n > 0);
        sent += (size_t)n;
    }
    sent = 0u;
    for (size_t i = 0u; (i < 2000u) && (sent < sizeof(body)); i++) {
        ssize_t n = send(fd, body + sent, sizeof(body) - sent, MSG_NOSIGNAL);
        CHECK(n > 0);
        sent += (size_t)n;
    }

    char resp[1024];
    size_t got = 0u;
    bool eof = false;
    for (int i = 0; (i < 200) && !eof; i++) {
        pump(15u);
        for (;;) {
            if (got >= sizeof(resp) - 1u) {
                break;
            }
            ssize_t n = recv(fd, resp + got, sizeof(resp) - 1u - got,
                             MSG_DONTWAIT);
            if (n > 0) {
                got += (size_t)n;
                continue;
            }
            if (n == 0) {
                eof = true;
                break;
            }
            CHECK(errno != ECONNRESET);
            CHECK((errno == EAGAIN) || (errno == EWOULDBLOCK));
            break;
        }
    }
    resp[got] = '\0';
    CHECK(eof);
    CHECK((got >= 12u) && (atoi(resp + 9) == 501));
    CHECK(shutdown(fd, SHUT_WR) == 0);
    pump(20u);
    CHECK(close(fd) == 0);
    v380_http_shutdown(&g_hs, g_loop);
    v380_loop_free(g_loop);
    return 0;
}

int main(void)
{
    RUN(head_parser_cases);
    RUN(loopback_endpoints);
    RUN(http_digest_auth);
    RUN(early_error_drains_input);
    return test_report();
}
