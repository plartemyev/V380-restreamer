/* SPDX-License-Identifier: GPL-2.0-only */

/* Nonblocking HTTP/1.1 server for /healthz, /readyz, /metrics (Prometheus),
 * and ONVIF SOAP 1.2 POST endpoints (PLAN.md sections 12.1, 12.2, 13.3, 15).
 * Content-Length only (chunked Transfer-Encoding rejected with 501),
 * Connection: close, fixed 32-slot client table allocated once at startup. */

#include "v380/http.h"

#include "v380/assert.h"
#include "v380/log.h"
#include "v380/net.h"
#include "v380/onvif.h"
#include "v380/util.h"

#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>

#define V380_HTTP_COMPONENT "http"
#define V380_HTTP_MAX_ACCEPTS_PER_WAKE 16
#define V380_HTTP_MAX_READS_PER_WAKE 8
#define V380_HTTP_MAX_WRITES_PER_WAKE 16
#define V380_HTTP_LISTEN_BACKLOG 32
/* Graceful close: after a response, half-close the write side and discard
 * unread request input for a bounded time and byte count so the kernel does
 * not reset the connection before the client reads the response. */
#define V380_HTTP_DRAIN_MS 1000u
#define V380_HTTP_DRAIN_MAX (1024u * 1024u)

typedef struct {
    char *buf;
    size_t cap;
    size_t len;
    bool overflow;
} tx_buf;

static bool is_retry_errno(int err)
{
    return (err == EAGAIN) || (err == EWOULDBLOCK) || (err == EINTR);
}

static char ascii_lower(char c)
{
    return ((c >= 'A') && (c <= 'Z')) ? (char)(c + ('a' - 'A')) : c;
}

static bool ci_eq(const char *s, size_t n, const char *lit)
{
    if (!V380_ASSERT(s != NULL) || !V380_ASSERT(lit != NULL)) {
        return false;
    }
    size_t ln = strlen(lit);
    if (n != ln) {
        return false;
    }
    for (size_t i = 0u; i < n; i++) {
        if (ascii_lower(s[i]) != ascii_lower(lit[i])) {
            return false;
        }
    }
    return true;
}

static bool is_host_char(char c)
{
    return ((c >= 'A') && (c <= 'Z')) || ((c >= 'a') && (c <= 'z')) ||
           ((c >= '0') && (c <= '9')) || (c == '.') || (c == '-');
}

/* True when v[n] starts an optional ":port" tail through the end of v. */
static bool host_port_tail(const char *v, size_t n)
{
    if (!V380_ASSERT(v != NULL)) {
        return false;
    }
    return (n == 0u) || ((v[0] == ':') && (n >= 2u) &&
                         (memchr(v + 1u, ':', n - 1u) == NULL));
}

/* Extracts the plain host (IPv6 brackets removed) before an optional
 * ":port" into out[0..cap). */
static void parse_host_header(const char *v, size_t n, char *out, size_t cap)
{
    if (!V380_ASSERT(v != NULL) || !V380_ASSERT(out != NULL) ||
        !V380_ASSERT(cap > 0u)) {
        return;
    }
    if ((n > 0u) && (v[0] == '[')) {
        const char *close = memchr(v + 1u, ']', n - 1u);
        if ((close == NULL) ||
            !host_port_tail(close + 1u, (size_t)((v + n) - (close + 1u)))) {
            out[0] = '\0';
            return;
        }
        size_t hlen = (size_t)(close - (v + 1u));
        char buf[INET6_ADDRSTRLEN];
        if ((hlen == 0u) || (hlen >= sizeof(buf)) || (hlen >= cap)) {
            out[0] = '\0';
            return;
        }
        (void)memcpy(buf, v + 1u, hlen);
        buf[hlen] = '\0';
        struct in6_addr a6;
        if (inet_pton(AF_INET6, buf, &a6) != 1) {
            out[0] = '\0';
            return;
        }
        (void)memcpy(out, buf, hlen + 1u);
        return;
    }
    size_t hlen = 0u;
    while ((hlen < n) && (v[hlen] != ':')) {
        if (!is_host_char(v[hlen])) {
            out[0] = '\0';
            return;
        }
        hlen++;
    }
    if ((hlen == 0u) || (hlen >= cap)) {
        out[0] = '\0';
        return;
    }
    (void)memcpy(out, v, hlen);
    out[hlen] = '\0';
}

/* Parses an unsigned decimal Content-Length without overflow. */
static v380_http_parse_err parse_content_length(const char *v, size_t n,
                                                size_t *out)
{
    if (!V380_ASSERT(v != NULL) || !V380_ASSERT(out != NULL)) {
        return V380_HTTP_PARSE_BAD;
    }
    if ((n == 0u) || (n > 10u)) {
        return V380_HTTP_PARSE_BAD;
    }
    uint64_t val = 0u;
    for (size_t i = 0u; i < n; i++) {
        if ((v[i] < '0') || (v[i] > '9')) {
            return V380_HTTP_PARSE_BAD;
        }
        val = (val * 10u) + (uint64_t)(v[i] - '0');
        if (val > (uint64_t)V380_HTTP_BODY_MAX) {
            return V380_HTTP_PARSE_TOO_LARGE;
        }
    }
    *out = (size_t)val;
    return V380_HTTP_PARSE_OK;
}

/* Parses "METHOD SP TARGET SP HTTP/1.[01]". Rejects paths not starting with '/'. */
static v380_http_parse_err parse_request_line(const char *line, size_t n,
                                              v380_http_req *out)
{
    if (!V380_ASSERT(line != NULL) || !V380_ASSERT(out != NULL)) {
        return V380_HTTP_PARSE_BAD;
    }
    if ((n == 0u) || (n > V380_HTTP_REQ_LINE_MAX)) {
        return V380_HTTP_PARSE_BAD;
    }
    const char *sp1 = memchr(line, ' ', n);
    if ((sp1 == NULL) || (sp1 == line)) {
        return V380_HTTP_PARSE_BAD;
    }
    size_t mlen = (size_t)(sp1 - line);
    const char *rest = sp1 + 1;
    size_t rlen = n - mlen - 1u;
    const char *sp2 = memchr(rest, ' ', rlen);
    if ((sp2 == NULL) || (sp2 == rest)) {
        return V380_HTTP_PARSE_BAD;
    }
    size_t tlen = (size_t)(sp2 - rest);
    const char *ver = sp2 + 1;
    size_t vlen = rlen - tlen - 1u;
    bool ver_ok = (vlen == 8u) &&
                  ((memcmp(ver, "HTTP/1.1", 8u) == 0) ||
                   (memcmp(ver, "HTTP/1.0", 8u) == 0));
    if (!ver_ok || (rest[0] != '/')) {
        return V380_HTTP_PARSE_BAD;
    }
    if ((mlen == 3u) && (memcmp(line, "GET", 3u) == 0)) {
        out->method = V380_HTTP_M_GET;
    } else if ((mlen == 4u) && (memcmp(line, "POST", 4u) == 0)) {
        out->method = V380_HTTP_M_POST;
    } else {
        out->method = V380_HTTP_M_OTHER;
    }
    /* Strip query string; cap path cleanly. */
    const char *q = memchr(rest, '?', tlen);
    size_t plen = (q != NULL) ? (size_t)(q - rest) : tlen;
    if ((plen == 0u) || (plen >= sizeof(out->path))) {
        return V380_HTTP_PARSE_BAD;
    }
    (void)memcpy(out->path, rest, plen);
    out->path[plen] = '\0';
    return V380_HTTP_PARSE_OK;
}

/* True when v is the application/soap+xml media type, optionally followed by
 * parameters (the type token is compared case-insensitively). */
static bool is_soap_xml_content_type(const char *v, size_t vlen)
{
    if (!V380_ASSERT(v != NULL)) {
        return false;
    }
    const char *semi = memchr(v, ';', vlen);
    size_t mlen = (semi != NULL) ? (size_t)(semi - v) : vlen;
    while ((mlen > 0u) && ((v[mlen - 1u] == ' ') || (v[mlen - 1u] == '\t'))) {
        mlen--;
    }
    return ci_eq(v, mlen, "application/soap+xml");
}

/* Parses one "Name: Value" header line. */
static v380_http_parse_err parse_header_line(const char *line, size_t n,
                                             v380_http_req *out)
{
    if (!V380_ASSERT(line != NULL) || !V380_ASSERT(out != NULL)) {
        return V380_HTTP_PARSE_BAD;
    }
    const char *colon = memchr(line, ':', n);
    if ((colon == NULL) || (colon == line)) {
        return V380_HTTP_PARSE_BAD;
    }
    size_t klen = (size_t)(colon - line);
    const char *v = colon + 1;
    size_t vlen = n - klen - 1u;
    while ((vlen > 0u) && ((v[0] == ' ') || (v[0] == '\t'))) {
        v++;
        vlen--;
    }
    while ((vlen > 0u) && ((v[vlen - 1u] == ' ') || (v[vlen - 1u] == '\t'))) {
        vlen--;
    }
    if (ci_eq(line, klen, "Transfer-Encoding")) {
        return V380_HTTP_PARSE_CHUNKED;
    }
    if (ci_eq(line, klen, "Content-Length")) {
        if (out->has_content_length) {
            return V380_HTTP_PARSE_BAD; /* duplicate Content-Length forbidden */
        }
        out->has_content_length = true;
        return parse_content_length(v, vlen, &out->content_length);
    }
    if (ci_eq(line, klen, "Content-Type")) {
        out->soap_content_type = is_soap_xml_content_type(v, vlen);
    } else if (ci_eq(line, klen, "Authorization")) {
        if (out->has_authorization || (vlen > V380_DIGEST_HEADER_MAX)) {
            return V380_HTTP_PARSE_BAD;
        }
        (void)memcpy(out->authorization, v, vlen);
        out->authorization[vlen] = '\0';
        out->has_authorization = true;
    } else if (ci_eq(line, klen, "Host")) {
        parse_host_header(v, vlen, out->host, sizeof(out->host));
    }
    return V380_HTTP_PARSE_OK;
}

/* Finds the CRLFCRLF terminator within cap bytes; returns 0 if incomplete. */
static size_t find_head_end(const char *buf, size_t len, size_t cap)
{
    if (!V380_ASSERT((buf != NULL) || (len == 0u))) {
        return 0u;
    }
    size_t lim = (len < cap) ? len : cap;
    for (size_t i = 0u; (i + 3u) < lim; i++) {
        if ((buf[i] == '\r') && (buf[i + 1u] == '\n') &&
            (buf[i + 2u] == '\r') && (buf[i + 3u] == '\n')) {
            return i + 4u;
        }
    }
    return 0u;
}

v380_http_parse_err v380_http_parse_head(const char *buf, size_t len,
                                         v380_http_req *out)
{
    if (!V380_ASSERT(out != NULL) ||
        !V380_ASSERT((buf != NULL) || (len == 0u))) {
        return V380_HTTP_PARSE_BAD;
    }
    (void)memset(out, 0, sizeof(*out));
    size_t scan = (len < V380_HTTP_HEAD_MAX) ? len : V380_HTTP_HEAD_MAX;
    if ((scan > 0u) && (memchr(buf, '\0', scan) != NULL)) {
        return V380_HTTP_PARSE_BAD;
    }
    size_t head_len = find_head_end(buf, len, V380_HTTP_HEAD_MAX);
    if (head_len == 0u) {
        return (len >= V380_HTTP_HEAD_MAX) ? V380_HTTP_PARSE_BAD
                                           : V380_HTTP_PARSE_PARTIAL;
    }
    out->head_len = head_len;
    size_t pos = 0u;
    size_t end_hdrs = head_len - 2u;
    bool first = true;
    size_t headers = 0u;
    for (size_t step = 0u; (pos < end_hdrs) &&
                           (step <= (size_t)V380_HTTP_MAX_HEADERS + 1u);
         step++) {
        const char *cr = memchr(buf + pos, '\r', end_hdrs - pos);
        if ((cr == NULL) || ((size_t)(cr - buf) + 1u >= end_hdrs) ||
            (cr[1] != '\n')) {
            return V380_HTTP_PARSE_BAD;
        }
        size_t llen = (size_t)(cr - (buf + pos));
        v380_http_parse_err rc;
        if (first) {
            first = false;
            rc = parse_request_line(buf + pos, llen, out);
        } else {
            headers++;
            if (headers > V380_HTTP_MAX_HEADERS) {
                return V380_HTTP_PARSE_BAD;
            }
            rc = parse_header_line(buf + pos, llen, out);
        }
        if (rc != V380_HTTP_PARSE_OK) {
            return rc;
        }
        pos += llen + 2u;
    }
    return (pos == end_hdrs) ? V380_HTTP_PARSE_OK : V380_HTTP_PARSE_BAD;
}

/* --- response formatting -------------------------------------------------- */

static bool tx_printf(tx_buf *b, const char *fmt, ...) V380_PRINTF_FMT(2, 3);

static bool tx_printf(tx_buf *b, const char *fmt, ...)
{
    if (!V380_ASSERT((b != NULL) && (fmt != NULL)) ||
        !V380_ASSERT((b->buf != NULL) && (b->cap > 0u))) {
        return false;
    }
    if (b->overflow || (b->len >= b->cap)) {
        b->overflow = true;
        return false;
    }
    va_list ap;
    va_start(ap, fmt);
    int n = vsnprintf(b->buf + b->len, b->cap - b->len, fmt, ap);
    va_end(ap);
    if ((n < 0) || ((size_t)n >= (b->cap - b->len))) {
        b->overflow = true;
        return false;
    }
    b->len += (size_t)n;
    return true;
}

static const char *status_text(unsigned code)
{
    switch (code) {
    case 200u:
        return "OK";
    case 400u:
        return "Bad Request";
    case 401u:
        return "Unauthorized";
    case 403u:
        return "Forbidden";
    case 404u:
        return "Not Found";
    case 405u:
        return "Method Not Allowed";
    case 413u:
        return "Payload Too Large";
    case 429u:
        return "Too Many Requests";
    case 500u:
        return "Internal Server Error";
    case 501u:
        return "Not Implemented";
    case 503u:
        return "Service Unavailable";
    default:
        return "Error";
    }
}

static void build_response(v380_http_client *c, unsigned code,
                           const char *ctype, const char *extra_hdr,
                           const char *body, size_t body_len)
{
    if (!V380_ASSERT((c != NULL) && (ctype != NULL)) ||
        !V380_ASSERT((body != NULL) || (body_len == 0u))) {
        return;
    }
    tx_buf b = {(char *)c->tx, sizeof(c->tx), 0u, false};
    bool ok = tx_printf(
        &b,
        "HTTP/1.1 %u %s\r\nContent-Type: %s\r\n%s"
        "Content-Length: %zu\r\nConnection: close\r\n\r\n",
        code, status_text(code), ctype, (extra_hdr != NULL) ? extra_hdr : "",
        body_len);
    size_t total = 0u;
    if (ok && v380_util_size_add(b.len, body_len, &total) &&
        (total <= sizeof(c->tx))) {
        if (body_len > 0u) {
            (void)memcpy(c->tx + b.len, body, body_len);
        }
        c->tx_off = 0u;
        c->tx_len = total;
        c->sending = true;
        return;
    }
    static const char fallback[] =
        "HTTP/1.1 500 Internal Server Error\r\nContent-Type: text/plain\r\n"
        "Content-Length: 9\r\nConnection: close\r\n\r\noverflow\n";
    (void)memcpy(c->tx, fallback, sizeof(fallback) - 1u);
    c->tx_off = 0u;
    c->tx_len = sizeof(fallback) - 1u;
    c->sending = true;
}

/* --- /readyz and /metrics ------------------------------------------------- */

static bool any_stream_streaming(const v380_http_server *hs)
{
    if (!V380_ASSERT(hs != NULL)) {
        return false;
    }
    for (size_t i = 0u; i < hs->cam_count; i++) {
        for (size_t qi = 0u; qi < V380_STREAM_COUNT; qi++) {
            const v380_camera_stream *st = &hs->cams[i].streams[qi];
            if (st->configured && (st->state == V380_CAM_STREAMING)) {
                return true;
            }
        }
    }
    return false;
}

/* Appends per-stream camera and RTSP Prometheus lines (camera names only). */
static bool append_stream_metrics(tx_buf *b, const v380_http_server *hs,
                                  size_t ci, size_t qi)
{
    if (!V380_ASSERT((b != NULL) && (hs != NULL)) ||
        !V380_ASSERT((ci < hs->cam_count) && (qi < V380_STREAM_COUNT))) {
        return false;
    }
    const v380_camera *cam = &hs->cams[ci];
    const v380_camera_stream *st = &cam->streams[qi];
    const char *n = cam->cfg->name;
    const char *q = v380_stream_name((v380_stream_kind)qi);
    uint32_t subs = (hs->rtsp != NULL)
                        ? v380_rtsp_stream_clients(hs->rtsp, (uint32_t)ci,
                                                   (v380_stream_kind)qi)
                        : 0u;
    const v380_rtsp_stream_stats *rss =
        (hs->rtsp != NULL) ? &hs->rtsp->stream_stats[ci][qi] : NULL;
    return tx_printf(
        b,
        "v380_camera_stream_up{camera=\"%s\",stream=\"%s\"} %d\n"
        "v380_camera_connects_total{camera=\"%s\",stream=\"%s\"} %llu\n"
        "v380_camera_reconnects_total{camera=\"%s\",stream=\"%s\"} %llu\n"
        "v380_camera_auth_failures_total{camera=\"%s\",stream=\"%s\",code=\"1011\"} %llu\n"
        "v380_camera_auth_failures_total{camera=\"%s\",stream=\"%s\",code=\"1012\"} %llu\n"
        "v380_camera_auth_failures_total{camera=\"%s\",stream=\"%s\",code=\"1018\"} %llu\n"
        "v380_camera_auth_failures_total{camera=\"%s\",stream=\"%s\",code=\"other\"} %llu\n"
        "v380_camera_video_frames_total{camera=\"%s\",stream=\"%s\"} %llu\n"
        "v380_camera_video_dropped_total{camera=\"%s\",stream=\"%s\"} %llu\n"
        "v380_camera_audio_frames_total{camera=\"%s\",stream=\"%s\"} %llu\n"
        "v380_camera_audio_dropped_total{camera=\"%s\",stream=\"%s\"} %llu\n"
        "v380_camera_audio_unsupported_total{camera=\"%s\",stream=\"%s\"} %llu\n"
        "v380_camera_malformed_fragments_total{camera=\"%s\",stream=\"%s\"} %llu\n"
        "v380_rtsp_stream_subscribers{camera=\"%s\",stream=\"%s\"} %u\n"
        "v380_rtsp_video_packets_total{camera=\"%s\",stream=\"%s\"} %llu\n"
        "v380_rtsp_video_dropped_total{camera=\"%s\",stream=\"%s\"} %llu\n"
        "v380_rtsp_audio_packets_total{camera=\"%s\",stream=\"%s\"} %llu\n"
        "v380_rtsp_audio_dropped_total{camera=\"%s\",stream=\"%s\"} %llu\n",
        n, q, (st->state == V380_CAM_STREAMING) ? 1 : 0, n, q,
        (unsigned long long)st->stats.connects, n, q,
        (unsigned long long)st->stats.reconnects, n, q,
        (unsigned long long)st->stats.auth_fail_user, n, q,
        (unsigned long long)st->stats.auth_fail_pass, n, q,
        (unsigned long long)st->stats.auth_fail_device, n, q,
        (unsigned long long)st->stats.auth_fail_other, n, q,
        (unsigned long long)st->stats.video_frames, n, q,
        (unsigned long long)st->stats.video_dropped, n, q,
        (unsigned long long)st->stats.audio_frames, n, q,
        (unsigned long long)st->stats.audio_dropped, n, q,
        (unsigned long long)st->stats.audio_unsupported, n, q,
        (unsigned long long)st->parser.malformed, n, q, subs, n, q,
        (unsigned long long)((rss != NULL) ? rss->video_packets : 0u), n, q,
        (unsigned long long)((rss != NULL) ? rss->video_dropped : 0u), n, q,
        (unsigned long long)((rss != NULL) ? rss->audio_packets : 0u), n, q,
        (unsigned long long)((rss != NULL) ? rss->audio_dropped : 0u));
}

static void handle_metrics(v380_http_server *hs, v380_http_client *c)
{
    if (!V380_ASSERT(hs != NULL) || !V380_ASSERT(c != NULL)) {
        return;
    }
    tx_buf b = {hs->scratch, sizeof(hs->scratch) - 512u, 0u, false};
    uint32_t clients =
        (hs->rtsp != NULL) ? v380_rtsp_client_count(hs->rtsp) : 0u;
    size_t pool_free = (hs->rtsp != NULL) ? hs->rtsp->free_count : 0u;
    const v380_rtsp_stats *rs = (hs->rtsp != NULL) ? &hs->rtsp->stats : NULL;
    bool ok = tx_printf(
        &b,
        "# TYPE v380_rtsp_clients_active gauge\n"
        "v380_rtsp_clients_active %u\n"
        "# TYPE v380_rtsp_pool_free_chunks gauge\n"
        "v380_rtsp_pool_free_chunks %zu\n"
        "# TYPE v380_rtsp_connections_total counter\n"
        "v380_rtsp_connections_total %llu\n"
        "# TYPE v380_rtsp_requests_total counter\n"
        "v380_rtsp_requests_total %llu\n"
        "# TYPE v380_rtsp_bad_requests_total counter\n"
        "v380_rtsp_bad_requests_total %llu\n"
        "# TYPE v380_rtsp_slow_disconnects_total counter\n"
        "v380_rtsp_slow_disconnects_total %llu\n"
        "# TYPE v380_http_requests_total counter\n"
        "v380_http_requests_total %llu\n"
        "v380_http_connections_rejected_total{reason=\"full\"} %llu\n"
        "v380_http_connections_rejected_total{reason=\"per_ip\"} %llu\n",
        clients, pool_free,
        (unsigned long long)((rs != NULL) ? rs->connections : 0u),
        (unsigned long long)((rs != NULL) ? rs->requests : 0u),
        (unsigned long long)((rs != NULL) ? rs->bad_requests : 0u),
        (unsigned long long)((rs != NULL) ? rs->slow_clients : 0u),
        (unsigned long long)hs->stats.requests,
        (unsigned long long)hs->stats.rejected_full,
        (unsigned long long)hs->stats.rejected_ip);
    for (size_t i = 0u; ok && (i < hs->cam_count); i++) {
        const v380_camera *cam = &hs->cams[i];
        ok = tx_printf(
            &b,
            "v380_camera_ptz_commands_total{camera=\"%s\"} %llu\n"
            "v380_camera_ptz_dropped_total{camera=\"%s\"} %llu\n",
            cam->cfg->name, (unsigned long long)cam->ptz.commands_total,
            cam->cfg->name, (unsigned long long)cam->ptz.dropped_total);
        for (size_t qi = 0u; ok && (qi < V380_STREAM_COUNT); qi++) {
            if (cam->streams[qi].configured) {
                ok = append_stream_metrics(&b, hs, i, qi);
            }
        }
    }
    if (!ok) {
        build_response(c, 500u, "text/plain; charset=utf-8", NULL,
                       "metrics overflow\n", 17u);
        return;
    }
    build_response(c, 200u, "text/plain; version=0.0.4; charset=utf-8", NULL,
                   hs->scratch, b.len);
}

static bool is_onvif_path(const char *path)
{
    if (!V380_ASSERT(path != NULL)) {
        return false;
    }
    return (strcmp(path, "/onvif/device_service") == 0) ||
           (strcmp(path, "/onvif/media_service") == 0) ||
           (strcmp(path, "/onvif/ptz_service") == 0);
}

static void handle_onvif(v380_http_server *hs, v380_http_client *c,
                         const v380_http_req *req)
{
    if (!V380_ASSERT(hs != NULL) || !V380_ASSERT(c != NULL) ||
        !V380_ASSERT(req != NULL)) {
        return;
    }
    if (req->method != V380_HTTP_M_POST) {
        build_response(c, 405u, "text/plain; charset=utf-8", "Allow: POST\r\n",
                       "method not allowed\n", 19u);
        return;
    }
    if (!req->soap_content_type) {
        /* ONVIF SOAP 1.2 requires application/soap+xml; requiring it also
         * blocks browser simple-request CSRF from a LAN page. */
        build_response(c, 415u, "text/plain; charset=utf-8", NULL,
                       "unsupported media type\n", 23u);
        return;
    }
    hs->stats.onvif_requests++;
    v380_onvif_service service = V380_ONVIF_DEVICE;
    if (strcmp(req->path, "/onvif/media_service") == 0) {
        service = V380_ONVIF_MEDIA;
    } else if (strcmp(req->path, "/onvif/ptz_service") == 0) {
        service = V380_ONVIF_PTZ;
    }
    v380_onvif_ctx ctx = {
        .cams = hs->cams,
        .cam_count = hs->cam_count,
        .host = (req->host[0] != '\0') ? req->host : c->local_ip,
        .http_port = hs->port,
        .rtsp_port = hs->rtsp_port,
        .version = V380_VERSION,
        .service = service,
    };
    size_t soap_len = 0u;
    unsigned status = 500u;
    if (!v380_onvif_handle(&ctx, (const char *)(c->rx + req->head_len),
                           req->content_length, hs->scratch,
                           sizeof(hs->scratch) - 512u, &soap_len, &status)) {
        build_response(c, 500u, "text/plain; charset=utf-8", NULL,
                       "onvif error\n", 12u);
        return;
    }
    build_response(c, status, "application/soap+xml; charset=utf-8", NULL,
                   hs->scratch, soap_len);
}

static void handle_readyz(const v380_http_server *hs, v380_http_client *c)
{
    if (!V380_ASSERT(hs != NULL) || !V380_ASSERT(c != NULL)) {
        return;
    }
    if (any_stream_streaming(hs)) {
        build_response(c, 200u, "text/plain; charset=utf-8", NULL, "ready\n",
                       6u);
        return;
    }
    const char *msg = "not ready: no camera stream is streaming\n";
    build_response(c, 503u, "text/plain; charset=utf-8", NULL, msg,
                   strlen(msg));
}

/* Host-header guard against DNS rebinding: the request must name the
 * literal address it reached on this connection, or localhost on loopback. */
static bool http_host_allowed(const v380_http_client *c,
                              const v380_http_req *req)
{
    if (!V380_ASSERT(c != NULL) || !V380_ASSERT(req != NULL)) {
        return false;
    }
    if (req->host[0] == '\0') {
        return false;
    }
    if (strcmp(req->host, c->local_ip) == 0) {
        return true;
    }
    return v380_net_ip_is_loopback(&c->local_addr) &&
           ci_eq(req->host, strlen(req->host), "localhost");
}

static bool http_request_authorized(const v380_http_server *hs,
                                    const v380_http_req *req)
{
    if (!V380_ASSERT(hs != NULL) || !V380_ASSERT(req != NULL)) {
        return false;
    }
    if (!hs->auth.enabled) {
        return true;
    }
    if (!req->has_authorization) {
        return false;
    }
    const char *method = (req->method == V380_HTTP_M_GET)    ? "GET"
                         : (req->method == V380_HTTP_M_POST) ? "POST"
                                                             : "OTHER";
    return v380_digest_verify(&hs->auth, req->authorization, method,
                              req->path) == V380_DIGEST_OK;
}

static void respond_http_unauthorized(v380_http_server *hs, v380_http_client *c)
{
    if (!V380_ASSERT(hs != NULL) || !V380_ASSERT(c != NULL)) {
        return;
    }
    char challenge[V380_DIGEST_HEADER_MAX];
    size_t clen = 0u;
    if (!v380_digest_challenge(&hs->auth, true, challenge, sizeof(challenge),
                               &clen)) {
        build_response(c, 500u, "text/plain; charset=utf-8", NULL,
                       "challenge failed\n", 17u);
        return;
    }
    char extra[V380_DIGEST_HEADER_MAX + 32u];
    int n =
        snprintf(extra, sizeof(extra), "WWW-Authenticate: %s\r\n", challenge);
    if (!V380_ASSERT((n >= 0) && ((size_t)n < sizeof(extra)))) {
        return;
    }
    static const char body[] = "authentication required\n";
    build_response(c, 401u, "text/plain; charset=utf-8", extra, body,
                   sizeof(body) - 1u);
}

static void dispatch_request(v380_http_server *hs, v380_http_client *c,
                             const v380_http_req *req)
{
    if (!V380_ASSERT(hs != NULL) || !V380_ASSERT(c != NULL) ||
        !V380_ASSERT(req != NULL)) {
        return;
    }
    hs->stats.requests++;
    if (req->host[0] == '\0') {
        static const char msg[] = "missing Host header\n";
        build_response(c, 400u, "text/plain; charset=utf-8", NULL, msg,
                       sizeof(msg) - 1u);
        return;
    }
    if (!http_host_allowed(c, req)) {
        static const char msg[] = "host not allowed\n";
        build_response(c, 403u, "text/plain; charset=utf-8", NULL, msg,
                       sizeof(msg) - 1u);
        return;
    }
    if (!http_request_authorized(hs, req)) {
        respond_http_unauthorized(hs, c);
        return;
    }
    if (is_onvif_path(req->path)) {
        handle_onvif(hs, c, req);
        return;
    }
    bool health = (strcmp(req->path, "/healthz") == 0);
    bool ready = (strcmp(req->path, "/readyz") == 0);
    bool metrics = (strcmp(req->path, "/metrics") == 0);
    if (!health && !ready && !metrics) {
        build_response(c, 404u, "text/plain; charset=utf-8", NULL,
                       "not found\n", 10u);
        return;
    }
    if (req->method != V380_HTTP_M_GET) {
        build_response(c, 405u, "text/plain; charset=utf-8", "Allow: GET\r\n",
                       "method not allowed\n", 19u);
        return;
    }
    if (health) {
        build_response(c, 200u, "text/plain; charset=utf-8", NULL, "ok\n", 3u);
    } else if (ready) {
        handle_readyz(hs, c);
    } else {
        handle_metrics(hs, c);
    }
}

/* --- connection lifecycle ------------------------------------------------- */

static void client_reset(v380_http_client *c)
{
    if (!V380_ASSERT(c != NULL)) {
        return;
    }
    c->active = false;
    c->sending = false;
    c->draining = false;
    c->fd = -1;
    c->watch = -1;
    c->timer = -1;
    c->rx_len = 0u;
    c->drain_bytes = 0u;
    c->tx_off = 0u;
    c->tx_len = 0u;
    (void)memset(&c->peer_addr, 0, sizeof(c->peer_addr));
    (void)memset(&c->local_addr, 0, sizeof(c->local_addr));
    c->peer_ip[0] = '\0';
    c->local_ip[0] = '\0';
}

static void client_close(v380_http_server *hs, uint32_t id, v380_loop *loop)
{
    if (!V380_ASSERT((hs != NULL) && (loop != NULL) &&
                     (hs->clients != NULL)) ||
        !V380_ASSERT(id < V380_HTTP_MAX_CLIENTS)) {
        return;
    }
    v380_http_client *c = &hs->clients[id];
    if (!c->active) {
        return;
    }
    if (c->timer >= 0) {
        v380_loop_timer_cancel(loop, c->timer);
    }
    if (c->watch >= 0) {
        v380_loop_unwatch(loop, c->watch);
    }
    if (c->fd >= 0) {
        /* Teardown path: a failed close has no recovery action (rule 7). */
        (void)v380_net_close(c->fd);
    }
    client_reset(c);
}

/* The response is on the wire: send FIN, then discard unread input briefly
 * so close() does not turn the response into a TCP reset. */
static void begin_drain(v380_http_server *hs, uint32_t id, v380_loop *loop)
{
    if (!V380_ASSERT((hs != NULL) && (loop != NULL)) ||
        !V380_ASSERT(id < V380_HTTP_MAX_CLIENTS)) {
        return;
    }
    v380_http_client *c = &hs->clients[id];
    if (!c->active) {
        return;
    }
    if (shutdown(c->fd, SHUT_WR) != 0) {
        client_close(hs, id, loop);
        return;
    }
    c->sending = false;
    c->draining = true;
    c->rx_len = 0u;
    c->drain_bytes = 0u;
    if (c->timer >= 0) {
        v380_loop_timer_cancel(loop, c->timer);
        c->timer = -1;
    }
    c->timer =
        v380_loop_timer(loop, V380_HTTP_DRAIN_MS, V380_LK_HTTP_TIMER, id, 0u);
    if ((c->timer < 0) ||
        (v380_loop_watch_set(loop, c->watch, V380_LO_IN) != 0)) {
        client_close(hs, id, loop);
    }
}

/* Discards unread input of a half-closed connection until EOF, the byte
 * cap, or the drain timer. */
static void drain_input(v380_http_server *hs, uint32_t id, v380_loop *loop)
{
    if (!V380_ASSERT((hs != NULL) && (loop != NULL)) ||
        !V380_ASSERT(id < V380_HTTP_MAX_CLIENTS)) {
        return;
    }
    v380_http_client *c = &hs->clients[id];
    for (int i = 0; (i < V380_HTTP_MAX_READS_PER_WAKE) && c->active &&
                    c->draining;
         i++) {
        size_t room = (size_t)V380_HTTP_DRAIN_MAX - c->drain_bytes;
        if (room == 0u) {
            client_close(hs, id, loop);
            return;
        }
        size_t cap = (room < sizeof(c->rx)) ? room : sizeof(c->rx);
        c->rx_len = 0u;
        v380_net_err rc = v380_net_read(c->fd, c->rx, cap, &c->rx_len);
        if ((rc == V380_NET_ERROR) || (rc == V380_NET_EOF)) {
            client_close(hs, id, loop);
            return;
        }
        c->drain_bytes += c->rx_len;
        c->rx_len = 0u;
        if (c->drain_bytes >= (size_t)V380_HTTP_DRAIN_MAX) {
            client_close(hs, id, loop);
            return;
        }
        if (rc == V380_NET_WOULD_BLOCK) {
            return;
        }
    }
}

static void flush_tx(v380_http_server *hs, uint32_t id, v380_loop *loop)
{
    if (!V380_ASSERT((hs != NULL) && (loop != NULL)) ||
        !V380_ASSERT(id < V380_HTTP_MAX_CLIENTS)) {
        return;
    }
    v380_http_client *c = &hs->clients[id];
    for (int i = 0; (c->tx_off < c->tx_len) && (i < V380_HTTP_MAX_WRITES_PER_WAKE);
         i++) {
        size_t rem = c->tx_len - c->tx_off;
        size_t before = rem;
        v380_net_err rc = v380_net_write(c->fd, c->tx + c->tx_off, &rem);
        c->tx_off += (before - rem);
        if (rc == V380_NET_WOULD_BLOCK) {
            if (v380_loop_watch_set(loop, c->watch, V380_LO_OUT) != 0) {
                client_close(hs, id, loop);
            }
            return;
        }
        if (rc != V380_NET_OK) {
            client_close(hs, id, loop);
            return;
        }
    }
    if (c->tx_off >= c->tx_len) {
        begin_drain(hs, id, loop); /* Connection: close */
    }
}

static void try_process_rx(v380_http_server *hs, uint32_t id, v380_loop *loop)
{
    if (!V380_ASSERT((hs != NULL) && (loop != NULL)) ||
        !V380_ASSERT(id < V380_HTTP_MAX_CLIENTS)) {
        return;
    }
    v380_http_client *c = &hs->clients[id];
    v380_http_req req;
    v380_http_parse_err rc =
        v380_http_parse_head((const char *)c->rx, c->rx_len, &req);
    if (rc == V380_HTTP_PARSE_PARTIAL) {
        return;
    }
    if (rc != V380_HTTP_PARSE_OK) {
        hs->stats.bad_requests++;
        unsigned code = (rc == V380_HTTP_PARSE_CHUNKED)   ? 501u
                        : (rc == V380_HTTP_PARSE_TOO_LARGE) ? 413u
                                                            : 400u;
        const char *msg = (code == 501u)   ? "chunked encoding not supported\n"
                          : (code == 413u) ? "payload too large\n"
                                           : "bad request\n";
        build_response(c, code, "text/plain; charset=utf-8", NULL, msg,
                       strlen(msg));
        flush_tx(hs, id, loop);
        return;
    }
    size_t need = 0u;
    if (!v380_util_size_add(req.head_len, req.content_length, &need) ||
        (need > sizeof(c->rx))) {
        hs->stats.bad_requests++;
        build_response(c, 413u, "text/plain; charset=utf-8", NULL,
                       "payload too large\n", 18u);
        flush_tx(hs, id, loop);
        return;
    }
    if (c->rx_len < need) {
        return; /* wait for the rest of the body */
    }
    dispatch_request(hs, c, &req);
    flush_tx(hs, id, loop);
}

void v380_http_on_event(v380_http_server *hs, uint32_t id, v380_loop *loop,
                        uint32_t events)
{
    if (!V380_ASSERT((hs != NULL) && (loop != NULL) &&
                     (hs->clients != NULL)) ||
        !V380_ASSERT(id < V380_HTTP_MAX_CLIENTS)) {
        return;
    }
    v380_http_client *c = &hs->clients[id];
    if (!c->active) {
        return;
    }
    if (c->draining) {
        if ((events & V380_LO_ERROR) != 0u) {
            client_close(hs, id, loop);
            return;
        }
        if ((events & V380_LO_IN) != 0u) {
            drain_input(hs, id, loop);
        }
        return;
    }
    if (c->sending) {
        if ((events & V380_LO_ERROR) != 0u) {
            client_close(hs, id, loop);
            return;
        }
        if ((events & V380_LO_OUT) != 0u) {
            flush_tx(hs, id, loop);
        }
        return;
    }
    if ((events & V380_LO_IN) != 0u) {
        for (int i = 0; (i < V380_HTTP_MAX_READS_PER_WAKE) && c->active &&
                        !c->sending && !c->draining;
             i++) {
            v380_net_err rc =
                v380_net_read(c->fd, c->rx, sizeof(c->rx), &c->rx_len);
            if (rc == V380_NET_ERROR) {
                client_close(hs, id, loop);
                return;
            }
            try_process_rx(hs, id, loop);
            if (!c->active || c->sending || c->draining) {
                return;
            }
            if (rc == V380_NET_EOF) {
                client_close(hs, id, loop);
                return;
            }
            if (rc == V380_NET_WOULD_BLOCK) {
                return;
            }
        }
    }
    if (c->active && ((events & V380_LO_ERROR) != 0u)) {
        client_close(hs, id, loop);
    }
}

void v380_http_on_timer(v380_http_server *hs, uint32_t id, v380_loop *loop)
{
    if (!V380_ASSERT((hs != NULL) && (loop != NULL) &&
                     (hs->clients != NULL)) ||
        !V380_ASSERT(id < V380_HTTP_MAX_CLIENTS)) {
        return;
    }
    hs->clients[id].timer = -1;
    client_close(hs, id, loop);
}

/* --- listener and startup ------------------------------------------------- */

static bool set_socket_flags(int fd)
{
    if (!V380_ASSERT(fd >= 0)) {
        return false;
    }
    int fl = fcntl(fd, F_GETFL, 0);
    int fdfl = fcntl(fd, F_GETFD, 0);
    if ((fl < 0) || (fdfl < 0)) {
        return false;
    }
    unsigned int flags = (unsigned int)fl | (unsigned int)O_NONBLOCK;
    unsigned int dflags = (unsigned int)fdfl | (unsigned int)FD_CLOEXEC;
    return (fcntl(fd, F_SETFL, (int)flags) == 0) &&
           (fcntl(fd, F_SETFD, (int)dflags) == 0);
}

/* Finds a free client slot while enforcing the per-IP cap. Returns false and
 * updates the rejection counters when no slot can be granted. */
static bool pick_client_slot(v380_http_server *hs, const v380_ip_addr *peer,
                             uint32_t *slot_out)
{
    if (!V380_ASSERT((hs != NULL) && (peer != NULL) && (slot_out != NULL)) ||
        !V380_ASSERT(hs->clients != NULL)) {
        return false;
    }
    uint32_t idx = V380_HTTP_MAX_CLIENTS;
    uint32_t same_ip = 0u;
    for (uint32_t i = 0u; i < V380_HTTP_MAX_CLIENTS; i++) {
        if (!hs->clients[i].active) {
            if (idx == V380_HTTP_MAX_CLIENTS) {
                idx = i;
            }
        } else if (v380_net_ip_equal(&hs->clients[i].peer_addr, peer)) {
            same_ip++;
        }
    }
    if ((idx == V380_HTTP_MAX_CLIENTS) || (same_ip >= V380_HTTP_MAX_PER_IP)) {
        if (idx == V380_HTTP_MAX_CLIENTS) {
            hs->stats.rejected_full++;
        } else {
            hs->stats.rejected_ip++;
        }
        v380_log(V380_LOG_DEBUG, V380_HTTP_COMPONENT,
                 (idx == V380_HTTP_MAX_CLIENTS) ? "table_full" : "per_ip_limit",
                 "clients=%u per_ip=%u", V380_HTTP_MAX_CLIENTS,
                 V380_HTTP_MAX_PER_IP);
        return false;
    }
    *slot_out = idx;
    return true;
}

static void client_add(v380_http_server *hs, v380_loop *loop, int fd,
                       const struct sockaddr_storage *peer, socklen_t plen)
{
    if (!V380_ASSERT((hs != NULL) && (loop != NULL) && (peer != NULL)) ||
        !V380_ASSERT((fd >= 0) && (hs->clients != NULL))) {
        return;
    }
    v380_ip_addr pip;
    v380_ip_addr lip;
    struct sockaddr_storage local;
    socklen_t llen = sizeof(local);
    if (!v380_net_from_sockaddr((const struct sockaddr *)peer, plen, &pip) ||
        (getsockname(fd, (struct sockaddr *)&local, &llen) != 0) ||
        !v380_net_from_sockaddr((const struct sockaddr *)&local, llen, &lip)) {
        (void)v380_net_close(fd);
        return;
    }
    uint32_t idx = V380_HTTP_MAX_CLIENTS;
    if (!pick_client_slot(hs, &pip, &idx)) {
        /* A refused descriptor has no recovery path. */
        (void)v380_net_close(fd);
        return;
    }
    v380_http_client *c = &hs->clients[idx];
    client_reset(c);
    c->active = true;
    c->fd = fd;
    c->peer_addr = pip;
    c->local_addr = lip;
    if (!v380_net_ip_format(&pip, c->peer_ip, sizeof(c->peer_ip)) ||
        !v380_net_ip_format(&lip, c->local_ip, sizeof(c->local_ip))) {
        client_close(hs, idx, loop);
        return;
    }
    const int one = 1;
    (void)setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof(one));
    c->watch = v380_loop_watch(loop, fd, V380_LK_HTTP_CLIENT, idx, V380_LO_IN);
    c->timer = v380_loop_timer(loop, V380_HTTP_TIMEOUT_MS, V380_LK_HTTP_TIMER,
                               idx, 0u);
    if ((c->watch < 0) || (c->timer < 0)) {
        client_close(hs, idx, loop);
        return;
    }
    hs->stats.connections++;
}

void v380_http_accept(v380_http_server *hs, v380_loop *loop)
{
    if (!V380_ASSERT((hs != NULL) && (loop != NULL)) ||
        !V380_ASSERT(hs->lfd >= 0)) {
        return;
    }
    for (int i = 0; i < V380_HTTP_MAX_ACCEPTS_PER_WAKE; i++) {
        struct sockaddr_storage peer;
        socklen_t plen = sizeof(peer);
        int fd = accept(hs->lfd, (struct sockaddr *)&peer, &plen);
        if (fd < 0) {
            if (!is_retry_errno(errno)) {
                v380_log(V380_LOG_WARN, V380_HTTP_COMPONENT, "accept_failed",
                         "errno=%d", errno);
            }
            return;
        }
        if (set_socket_flags(fd)) {
            client_add(hs, loop, fd, &peer, plen);
        } else {
            (void)v380_net_close(fd);
        }
    }
}

static int open_listener(v380_http_server *hs, const v380_server_config *cfg)
{
    if (!V380_ASSERT(hs != NULL) || !V380_ASSERT(cfg != NULL)) {
        return -EINVAL;
    }
    int family = (int)cfg->http_bind_addr.family;
    if ((family != AF_INET) && (family != AF_INET6)) {
        return -EINVAL;
    }
    int fd = socket(family, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
    if (fd < 0) {
        return -errno;
    }
    const int one = 1;
    (void)setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
    if (family == AF_INET6) {
        const int zero = 0;
        if (setsockopt(fd, IPPROTO_IPV6, IPV6_V6ONLY, &zero, sizeof(zero)) !=
            0) {
            int err = errno;
            (void)v380_net_close(fd);
            return -err;
        }
    }
    struct sockaddr_storage sa;
    socklen_t slen =
        v380_net_to_sockaddr(&cfg->http_bind_addr, cfg->http_port, &sa);
    if ((slen == 0u) || (bind(fd, (const struct sockaddr *)&sa, slen) != 0) ||
        (listen(fd, V380_HTTP_LISTEN_BACKLOG) != 0)) {
        int err = (slen == 0u) ? EINVAL : errno;
        (void)v380_net_close(fd);
        return -err;
    }
    struct sockaddr_storage actual;
    socklen_t alen = sizeof(actual);
    if (getsockname(fd, (struct sockaddr *)&actual, &alen) != 0) {
        int err = errno;
        (void)v380_net_close(fd);
        return -err;
    }
    hs->lfd = fd;
    hs->port = v380_net_sockaddr_port((const struct sockaddr *)&actual);
    return 0;
}

int v380_http_init(v380_http_server *hs, v380_loop *loop,
                   const v380_server_config *cfg, const v380_camera *cams,
                   size_t cam_count, const v380_rtsp_server *rtsp)
{
    if (!V380_ASSERT((hs != NULL) && (loop != NULL) && (cfg != NULL)) ||
        !V380_ASSERT(cam_count <= V380_CONFIG_MAX_CAMERAS) ||
        !V380_ASSERT((cams != NULL) || (cam_count == 0u))) {
        return -EINVAL;
    }
    (void)memset(hs, 0, sizeof(*hs));
    hs->cams = cams;
    hs->cam_count = cam_count;
    hs->rtsp = rtsp;
    hs->rtsp_port =
        ((rtsp != NULL) && (rtsp->port > 0u)) ? rtsp->port : cfg->rtsp_port;
    hs->lfd = -1;
    hs->lwatch = -1;
    v380_digest_err drc =
        v380_digest_auth_init(&hs->auth, cfg->auth_password_len > 0u,
                              cfg->auth_user, cfg->auth_password);
    if (drc != V380_DIGEST_OK) {
        return -EIO;
    }
    /* Startup-only allocation (rule 3): fixed 32-slot client table. */
    hs->clients = calloc(V380_HTTP_MAX_CLIENTS, sizeof(*hs->clients));
    if (hs->clients == NULL) {
        v380_digest_auth_zero(&hs->auth);
        return -ENOMEM;
    }
    for (uint32_t i = 0u; i < V380_HTTP_MAX_CLIENTS; i++) {
        client_reset(&hs->clients[i]);
    }
    int rc = open_listener(hs, cfg);
    if (rc == 0) {
        hs->lwatch = v380_loop_watch(loop, hs->lfd, V380_LK_HTTP_LISTENER, 0u,
                                     V380_LO_IN);
        if (hs->lwatch < 0) {
            rc = hs->lwatch;
            hs->lwatch = -1;
        }
    }
    if (rc != 0) {
        if (hs->lfd >= 0) {
            (void)v380_net_close(hs->lfd);
            hs->lfd = -1;
        }
        free(hs->clients);
        hs->clients = NULL;
        v380_digest_auth_zero(&hs->auth);
        v380_log(V380_LOG_ERROR, V380_HTTP_COMPONENT, "listen_failed",
                 "bind=%s port=%u errno=%d", cfg->http_bind,
                 (unsigned)cfg->http_port, -rc);
        return rc;
    }
    v380_log(V380_LOG_INFO, V380_HTTP_COMPONENT, "listening", "bind=%s port=%u",
             cfg->http_bind, (unsigned)hs->port);
    return 0;
}

void v380_http_shutdown(v380_http_server *hs, v380_loop *loop)
{
    if (!V380_ASSERT(hs != NULL) || !V380_ASSERT(loop != NULL)) {
        return;
    }
    if (hs->lwatch >= 0) {
        v380_loop_unwatch(loop, hs->lwatch);
        hs->lwatch = -1;
    }
    if (hs->lfd >= 0) {
        (void)v380_net_close(hs->lfd);
        hs->lfd = -1;
    }
    if (hs->clients != NULL) {
        for (uint32_t i = 0u; i < V380_HTTP_MAX_CLIENTS; i++) {
            if (hs->clients[i].active) {
                client_close(hs, i, loop);
            }
        }
        free(hs->clients);
        hs->clients = NULL;
    }
    v380_digest_auth_zero(&hs->auth);
    v380_log(V380_LOG_INFO, V380_HTTP_COMPONENT, "stopped", NULL);
}
