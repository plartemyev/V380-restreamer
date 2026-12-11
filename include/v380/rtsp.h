/* SPDX-License-Identifier: GPL-2.0-only */

/* RTSP server (PLAN.md sections 6.2, 10.4 and 11; RFC 2326): one IPv4
 * listener, a fixed table of client sessions, TCP interleaved and unicast
 * UDP transports, and the fan-out of camera access units to subscribers.
 *
 * Session life: NEW -> (DESCRIBE) -> SETUP -> READY -> PLAY -> PLAYING
 * -> TEARDOWN/EOF. One connection carries one session and one video track;
 * the camera stream is selected at SETUP and streaming starts at PLAY
 * with the next keyframe (a client never joins mid-GOP).
 *
 * Fan-out: every published access unit is packetized into each
 * subscriber's own media queue, a ring of 64 KiB chunks taken from a pool
 * shared by all clients and holding interleaved frames ("$" channel
 * length packet) for both transports. Each chunk records its own fill
 * level, so a chunk closed on a frame boundary is sent without padding.
 * The queue is bounded (PLAN.md section 10.4): a client whose queue stays
 * non-empty for more than 2 s loses non-keyframes, one that cannot drain
 * within 10 s is disconnected, and a slow client never delays the camera
 * or the other clients.
 *
 * Liveness: each client owns one loop timer. A session is closed after
 * 60 s without an RTSP request or RTCP packet from the client; a
 * streaming client also receives an RTCP sender report every 5 s. */

#ifndef V380_RTSP_H
#define V380_RTSP_H

#include "v380/camera.h"
#include "v380/loop.h"
#include "v380/rtp.h"

#include <netinet/in.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

/* Limits (PLAN.md sections 11.5 and 13.3). */
#define V380_RTSP_MAX_CLIENTS 64
/* Half the table: an NVR may record every camera of a 16-camera setup,
 * while one address can never take all the client slots. */
#define V380_RTSP_MAX_PER_IP 32
/* Headroom over the 8 MiB frame cap: the RTP/FU-A headers and the
 * interleaved prefixes make the wire form of a maximum frame ~8.1 MiB,
 * so an 8 MiB queue would reject the largest documented frame. */
#define V380_RTSP_QUEUE_MAX (9u * 1024u * 1024u)
#define V380_RTSP_RX_SIZE 16384u
#define V380_RTSP_HEAD_MAX 8192u
#define V380_RTSP_MAX_HEADERS 64
#define V380_RTSP_BODY_MAX 65536u
/* Interleaved frames up to this size are consumed; larger ones are
 * skipped without being buffered. */
#define V380_RTSP_FRAME_RX_MAX 8192u
/* Control send queue: RTSP responses (a DESCRIBE answer is ~2.5 KiB). */
#define V380_RTSP_CTRL_MAX 8192u
/* Media queues are rings of pool chunks, so the 9 MiB limit per client
 * costs 64 MiB once instead of 576 MiB of per-client buffers. A full
 * chunk always holds more than CHUNK_SIZE - V380_RTP_WIRE_MAX bytes
 * because frames are never split. */
#define V380_RTSP_CHUNK_SIZE 65536u
#define V380_RTSP_POOL_CHUNKS 1024u
#define V380_RTSP_QUEUE_CHUNKS (V380_RTSP_QUEUE_MAX / V380_RTSP_CHUNK_SIZE)
/* Timeouts and pacing (PLAN.md sections 6.2, 10.4 and 11.3). */
#define V380_RTSP_SESSION_TIMEOUT_MS 60000u
#define V380_RTSP_SR_INTERVAL_MS 5000u
#define V380_RTSP_SDP_WAIT_MS 2000u
#define V380_RTSP_QUEUE_STALE_MS 2000u
#define V380_RTSP_SLOW_CLIENT_MS 10000u
#define V380_RTSP_SESSION_ID_LEN 16
/* host[:port] echoed from the client's own request URL. */
#define V380_RTSP_AUTHORITY_MAX 63
/* "rtsp://" + authority + "/cam/" + camera name + "/hd/" + NUL. */
#define V380_RTSP_URL_MAX 160u
/* Requests per client inside one rate window. */
#define V380_RTSP_RATE_LIMIT 200
#define V380_RTSP_RATE_WINDOW_MS 10000u

typedef enum {
    V380_RTSP_CS_FREE = 0, /* slot not in use */
    V380_RTSP_CS_NEW,      /* accepted; no transport set up yet */
    V380_RTSP_CS_READY,    /* SETUP done; waiting for PLAY */
    V380_RTSP_CS_PLAYING   /* PLAY accepted; streaming from a keyframe */
} v380_rtsp_client_state;

typedef enum {
    V380_RTSP_TR_NONE = 0, /* no supported transport offered / not set up */
    V380_RTSP_TR_TCP,      /* interleaved on the control connection */
    V380_RTSP_TR_UDP       /* unicast UDP to the client's port pair */
} v380_rtsp_transport;

/* Fields are grouped by size so the table of 64 clients wastes no memory
 * on padding; inside a group the order follows the session life. */
typedef struct {
    /* 64-bit counters, clocks, and sizes. */
    uint64_t packets;          /* RTP packets queued (sender report) */
    uint64_t octets;           /* media bytes queued (sender report) */
    uint64_t last_activity_ms; /* last RTSP request or RTCP packet */
    uint64_t last_sr_ms;       /* last sender report */
    uint64_t sdp_deadline_ms;  /* end of the DESCRIBE wait */
    uint64_t queued_since_ms;  /* when the media queue went non-empty */
    uint64_t dropped;          /* access units dropped at this client */
    uint64_t rate_window_ms;   /* start of the current request window */
    uint64_t requests;         /* RTSP requests received */
    uint64_t rtcp_rx;          /* RTCP packets received */
    size_t quality;            /* v380_stream_kind of the subscribed stream */
    size_t rx_len;             /* bytes buffered in rx */
    size_t ctrl_len;           /* bytes queued in ctrl */
    size_t q_first; /* bytes of the oldest media chunk already sent */
    size_t q_used;  /* bytes held in the newest media chunk */
    size_t q_bytes; /* total media bytes queued */
    /* Descriptors and 32-bit state. */
    int fd;         /* control connection */
    int watch;      /* watcher slot of fd, or -1 */
    int rtcp_fd;    /* UDP RTCP socket, or -1 */
    int rtp_fd;     /* UDP RTP socket (send only), or -1 */
    int rtcp_watch; /* watcher slot of rtcp_fd, or -1 */
    int timer;      /* loop timer handle, or -1 */
    v380_rtsp_client_state state;
    v380_rtsp_transport transport;
    uint32_t camera;   /* index into the server's camera table */
    uint32_t ssrc;     /* RTP identity; random per session */
    uint32_t seq;      /* sequence number of the next packet */
    uint32_t last_ts;  /* RTP timestamp of the last queued access unit */
    uint32_t sdp_cseq; /* CSeq of the DESCRIBE being answered */
    uint32_t sdp_camera;
    v380_stream_kind sdp_quality;
    uint32_t rate_count; /* requests in the current window */
    uint32_t skip_left;  /* body or oversized frame bytes to drop */
    uint32_t q_head;     /* ring index of the oldest media chunk */
    uint32_t q_count;    /* media chunks held */
    /* Fill level of every ring slot: non-newest chunks are closed on a
     * frame boundary and are usually not full. */
    uint32_t q_used_ring[V380_RTSP_QUEUE_CHUNKS];
    /* Addresses. */
    struct sockaddr_in peer;      /* control peer; with UDP its port is
                                   * replaced by the client's RTP port */
    struct sockaddr_in rtcp_peer; /* UDP RTCP target */
    uint16_t server_port;         /* server RTP port (UDP transport) */
    /* Media send queue: ring of pool chunks holding whole interleaved
     * frames; only the newest chunk is open for appends (q_used), and
     * q_used_ring records every chunk's fill level. */
    uint16_t q_chunks[V380_RTSP_QUEUE_CHUNKS];
    /* Bytes. */
    uint8_t rtp_channel;
    uint8_t rtcp_channel;
    char peer_ip[INET_ADDRSTRLEN];
    char local_ip[INET_ADDRSTRLEN]; /* server side of the connection */
    char session[V380_RTSP_SESSION_ID_LEN + 1];
    char sdp_base[V380_RTSP_URL_MAX]; /* Content-Base of that DESCRIBE */
    bool active;
    bool bound;    /* SETUP selected a camera stream */
    bool keyed;    /* the client started from a keyframe */
    bool wait_sdp; /* a DESCRIBE waits for SPS/PPS (PLAN.md 11.3) */
    bool sdp_has_cseq;
    bool want_out; /* current EPOLLOUT interest */
    /* Buffers. */
    uint8_t ctrl[V380_RTSP_CTRL_MAX]; /* responses waiting for the socket */
    uint8_t rx[V380_RTSP_RX_SIZE];    /* request heads, interleaved frames */
} v380_rtsp_client;

typedef struct {
    const v380_camera *cams; /* camera table of the service */
    size_t cam_count;
    int lfd;           /* listener */
    int lwatch;        /* listener watcher slot, or -1 */
    uint32_t bind_net; /* UDP sockets bind the same address */
    uint16_t port;     /* listening port */
    /* Chunk pool behind the media queues (a free list of indices). */
    uint8_t *pool; /* V380_RTSP_POOL_CHUNKS x V380_RTSP_CHUNK_SIZE */
    uint16_t free_chunks[V380_RTSP_POOL_CHUNKS];
    size_t free_count;
    /* RTP timestamp of the latest access unit published per stream. */
    uint32_t stream_ts[V380_CONFIG_MAX_CAMERAS][V380_STREAM_COUNT];
    v380_rtsp_client clients[V380_RTSP_MAX_CLIENTS];
} v380_rtsp_server;

typedef struct {
    const char *s;
    size_t n;
} v380_rtsp_span;

/* --- request parsing (src/rtsp/rtsp_msg.c) -------------------------------- */

typedef enum {
    V380_RTSP_REQ_OK = 0,  /* a complete request head was parsed */
    V380_RTSP_REQ_PARTIAL, /* more bytes are needed */
    V380_RTSP_REQ_BAD      /* malformed or oversized; reject the request */
} v380_rtsp_req_err;

typedef enum {
    V380_RTSP_M_OPTIONS = 0,
    V380_RTSP_M_DESCRIBE,
    V380_RTSP_M_SETUP,
    V380_RTSP_M_PLAY,
    V380_RTSP_M_TEARDOWN,
    V380_RTSP_M_GET_PARAMETER,
    V380_RTSP_M_SET_PARAMETER,
    V380_RTSP_M_UNSUPPORTED /* well-formed line, unknown method */
} v380_rtsp_method;

typedef struct {
    v380_rtsp_transport kind; /* first supported alternative */
    uint8_t rtp_channel;      /* interleaved= RTP channel (TCP) */
    uint8_t rtcp_channel;     /* interleaved= RTCP channel (TCP) */
    uint16_t client_rtp_port;
    uint16_t client_rtcp_port;
} v380_rtsp_transport_req;

typedef struct {
    v380_rtsp_method method;
    v380_rtsp_span url; /* request target */
    bool has_cseq;
    uint32_t cseq;
    v380_rtsp_span session; /* Session token; n is 0 when absent */
    v380_rtsp_transport_req transport;
    bool has_content_length;
    uint32_t content_length;
    size_t head_len; /* bytes of the head including the final CRLFCRLF */
} v380_rtsp_request;

/* Parses the request head at the start of head. len is what has arrived
 * and cap the largest accepted head (V380_RTSP_HEAD_MAX). The spans in
 * *out point into head and stay valid until the caller reuses it. */
[[nodiscard]] v380_rtsp_req_err v380_rtsp_parse_request(const char *head,
                                                        size_t len, size_t cap,
                                                        v380_rtsp_request *out);

typedef struct {
    v380_rtsp_span authority; /* host[:port] of an absolute URL; empty when
                               * absent or not plain host characters */
    v380_rtsp_span name;      /* camera name */
    int quality;              /* v380_stream_kind, or -1 when absent */
    bool has_track;
    uint32_t track;
} v380_rtsp_url;

/* Splits "[rtsp://host[:port]]/cam/<name>[/<sd|hd>][/trackID=<n>][/]".
 * Only that path shape is accepted. */
[[nodiscard]] bool v380_rtsp_parse_url(v380_rtsp_span url, v380_rtsp_url *out);

/* --- backpressure (PLAN.md section 10.4) ---------------------------------- */

typedef enum {
    V380_RTSP_Q_SEND = 0, /* queue the access unit */
    V380_RTSP_Q_DROP,     /* the queue is stale: drop this non-keyframe */
    V380_RTSP_Q_SLOW      /* the client cannot drain: disconnect it */
} v380_rtsp_qdec;

/* Decision for an access unit arriving while the client queue has been
 * non-empty for age_ms (0 for an empty queue). */
v380_rtsp_qdec v380_rtsp_queue_decision(uint64_t age_ms, bool keyframe);

/* --- server --------------------------------------------------------------- */

/* Binds the RTSP listener to cfg->bind_net:cfg->rtsp_port (port 0 asks
 * for an ephemeral port, as the unit tests do; rs->port then holds the
 * port actually bound) and allocates the chunk pool (startup allocation,
 * rule 3). cams/count are the service's camera table, read for stream
 * names and SPS/PPS. Returns 0 or a negative errno; nothing is left
 * behind on failure. */
[[nodiscard]] int v380_rtsp_init(v380_rtsp_server *rs, v380_loop *loop,
                                 const v380_server_config *cfg,
                                 const v380_camera *cams, size_t cam_count);

/* Closes the listener and every client (RTCP BYE where a stream was
 * playing) and frees the pool. */
void v380_rtsp_shutdown(v380_rtsp_server *rs, v380_loop *loop);

/* Accepts pending connections (bounded per wake). */
void v380_rtsp_accept(v380_rtsp_server *rs, v380_loop *loop);

/* Control socket readiness of client slot id. */
void v380_rtsp_on_event(v380_rtsp_server *rs, uint32_t id, v380_loop *loop,
                        uint32_t events);

/* UDP RTCP socket readability of client slot id. */
void v380_rtsp_on_rtcp(v380_rtsp_server *rs, uint32_t id);

/* Timer expiry of client slot id: DESCRIBE wait, sender report, or the
 * session timeout. */
void v380_rtsp_on_timer(v380_rtsp_server *rs, uint32_t id, v380_loop *loop);

/* Fans one decrypted, validated video access unit out to the PLAYING
 * subscribers of that camera stream (the frame bus, PLAN.md section
 * 5.1). au is the Annex-B payload without the media header; key_hint is
 * the camera's own I-frame flag. Called from the camera dispatch; never
 * blocks and never allocates. */
void v380_rtsp_publish(v380_rtsp_server *rs, v380_loop *loop, uint32_t camera,
                       v380_stream_kind quality, const uint8_t *au, size_t len,
                       const v380_h264_info *info, bool key_hint);

#endif /* V380_RTSP_H */
