/* SPDX-License-Identifier: GPL-2.0-only */

/* HTTP/1.1 server for health, readiness, Prometheus metrics, and ONVIF SOAP
 * 1.2 endpoints. Nonblocking sockets
 * on the service reactor, Content-Length only (no chunked encoding),
 * Connection: close, fixed 32-slot client table allocated once at startup. */

#ifndef V380_HTTP_H
#define V380_HTTP_H

#include "v380/camera.h"
#include "v380/config.h"
#include "v380/digest.h"
#include "v380/loop.h"
#include "v380/onvif.h"
#include "v380/rtsp.h"

#include <netinet/in.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#define V380_HTTP_MAX_CLIENTS 32u
/* HTTP/ONVIF callers are short-lived health, metrics and SOAP clients; a
 * single peer may hold only a small share of the table so reconnecting
 * connections cannot pin all slots. */
#define V380_HTTP_MAX_PER_IP 4u
#define V380_HTTP_REQ_LINE_MAX 4096u
#define V380_HTTP_HEAD_MAX 8192u
#define V380_HTTP_BODY_MAX 65536u
#define V380_HTTP_MAX_HEADERS 64u
#define V380_HTTP_RX_SIZE (V380_HTTP_HEAD_MAX + V380_HTTP_BODY_MAX)
/* Holds the largest /metrics or ONVIF response for 16 cameras x 2 streams
 * with 64-character camera names (metrics ~75 KiB, GetProfiles ~71 KiB). */
#define V380_HTTP_TX_SIZE (128u * 1024u)
#define V380_HTTP_TIMEOUT_MS 10000u
#define V380_HTTP_PATH_MAX 128u
#define V380_HTTP_HOST_MAX 64u

typedef enum {
    V380_HTTP_M_GET = 0,
    V380_HTTP_M_POST,
    V380_HTTP_M_OTHER
} v380_http_method;

typedef enum {
    V380_HTTP_PARSE_OK = 0,
    V380_HTTP_PARSE_PARTIAL,
    V380_HTTP_PARSE_BAD,       /* 400 Bad Request */
    V380_HTTP_PARSE_TOO_LARGE, /* 413 Payload Too Large */
    V380_HTTP_PARSE_CHUNKED    /* 501 Not Implemented (Transfer-Encoding) */
} v380_http_parse_err;

typedef struct {
    v380_http_method method;
    char path[V380_HTTP_PATH_MAX];
    char host[V380_HTTP_HOST_MAX]; /* plain host without port, or empty */
    char authorization[V380_DIGEST_HEADER_MAX + 1u];
    size_t head_len;
    size_t content_length;
    bool has_content_length;
    bool soap_content_type; /* Content-Type is application/soap+xml */
    bool has_authorization;
} v380_http_req;

typedef struct {
    bool active;
    bool sending;  /* response buffered in tx; close once drained */
    bool draining; /* write half closed; discard unread input before close */
    int fd;
    int watch;
    int timer;
    v380_ip_addr peer_addr;
    v380_ip_addr local_addr;
    char peer_ip[V380_IP_STR_MAX];
    char local_ip[V380_IP_STR_MAX];
    size_t rx_len;
    size_t drain_bytes;
    size_t tx_off;
    size_t tx_len;
    uint8_t rx[V380_HTTP_RX_SIZE];
    uint8_t tx[V380_HTTP_TX_SIZE];
} v380_http_client;

typedef struct {
    uint64_t connections;
    uint64_t rejected_full;
    uint64_t rejected_ip;
    uint64_t requests;
    uint64_t bad_requests;
    uint64_t onvif_requests;
} v380_http_stats;

typedef struct {
    const v380_camera *cams;
    size_t cam_count;
    const v380_rtsp_server *rtsp;
    const v380_onvif_ptz_sink *ptz;
    int lfd;
    int lwatch;
    uint16_t port;      /* actual bound HTTP port (supports port 0 in tests) */
    uint16_t rtsp_port; /* RTSP port advertised in ONVIF GetStreamUri */
    v380_http_stats stats;
    v380_digest_auth auth; /* optional HTTP/ONVIF Digest credentials */
    /* Shared response assembly scratch buffer (single-threaded reactor). */
    char scratch[V380_HTTP_TX_SIZE];
    v380_http_client *clients; /* V380_HTTP_MAX_CLIENTS slots (startup alloc) */
} v380_http_server;

/* Parses an HTTP/1.x request head in buf[0..len). Rejects NUL bytes,
 * Transfer-Encoding, oversized request lines/headers/bodies, and malformed
 * headers. Pure function exposed for unit tests and fuzz_http. */
[[nodiscard]] v380_http_parse_err v380_http_parse_head(const char *buf,
                                                       size_t len,
                                                       v380_http_req *out);

/* Binds the HTTP/1.1 listener on cfg->http_bind_addr:cfg->http_port and
 * allocates the 32-slot client table (startup allocation, startup-only
 * allocation). Returns 0 or a negative errno; leaves nothing allocated on
 * failure. */
[[nodiscard]] int v380_http_init(v380_http_server *hs, v380_loop *loop,
                                 const v380_server_config *cfg,
                                 const v380_camera *cams, size_t cam_count,
                                 const v380_rtsp_server *rtsp,
                                 const v380_onvif_ptz_sink *ptz);

/* Closes listener and all clients and frees the client table. */
void v380_http_shutdown(v380_http_server *hs, v380_loop *loop);

/* Accepts pending connections (bounded per wake). */
void v380_http_accept(v380_http_server *hs, v380_loop *loop);

/* Handles readiness on HTTP client slot id. */
void v380_http_on_event(v380_http_server *hs, uint32_t id, v380_loop *loop,
                        uint32_t events);

/* Handles timeout expiry on HTTP client slot id. */
void v380_http_on_timer(v380_http_server *hs, uint32_t id, v380_loop *loop);

#endif /* V380_HTTP_H */
