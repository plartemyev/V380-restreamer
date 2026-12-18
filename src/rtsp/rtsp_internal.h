/* SPDX-License-Identifier: GPL-2.0-only */

/* Internal interfaces of the RTSP server modules (rtsp.c, rtsp_session.c,
 * rtsp_queue.c, rtsp_fanout.c, rtsp_transport.c). */

#ifndef V380_RTSP_INTERNAL_H
#define V380_RTSP_INTERNAL_H

#include "v380/rtsp.h"

#include "v380/assert.h"
#include "v380/log.h"
#include "v380/net.h"
#include "v380/sdp.h"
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
#include <time.h>
#include <unistd.h>

#define V380_RTSP_COMPONENT "rtsp"
#define V380_RTSP_MAX_ACCEPTS_PER_WAKE 16
#define V380_RTSP_MAX_READS_PER_WAKE 8
#define V380_RTSP_MAX_WRITES_PER_WAKE 16
#define V380_RTSP_MAX_UDP_SENDS_PER_WAKE 256
#define V380_RTSP_MAX_AUDIO_SENDS_PER_WAKE 64
#define V380_RTSP_MAX_UDP_RX_PER_WAKE 16
#define V380_RTSP_UDP_BIND_ATTEMPTS 64
/* The whole client table, minus nothing: an NVR opening one session per
 * camera connects in a burst, and every connection beyond the backlog
 * would stall in a SYN retry instead of being accepted promptly. */
#define V380_RTSP_LISTEN_BACKLOG 64
/* Response buffer: status line, headers, and the Content-Base URL. */
#define V380_RTSP_RESP_MAX 512
#define V380_RTSP_PUBLIC                                                       \
    "OPTIONS, DESCRIBE, SETUP, PLAY, TEARDOWN, GET_PARAMETER, "                \
    "SET_PARAMETER"

typedef enum {
    V380_RTSP_FLUSH_OK = 0,
    V380_RTSP_FLUSH_ERROR /* the socket failed; the client is unusable */
} flush_err;

typedef enum {
    V380_RTSP_ENQ_OK = 0,  /* the whole access unit is queued */
    V380_RTSP_ENQ_FULL,    /* this client's video queue cannot hold it */
    V380_RTSP_ENQ_NO_POOL, /* the shared chunk pool cannot hold it */
    V380_RTSP_ENQ_BAD      /* not Annex-B, or a reservation was wrong */
} enq_err;

typedef enum {
    V380_RTSP_STEP_OK = 0, /* input consumed; continue */
    V380_RTSP_STEP_MORE,   /* a partial frame or head; wait for input */
    V380_RTSP_STEP_CLOSED  /* the client was closed; stop */
} step_result;

typedef struct {
    char buf[V380_RTSP_RESP_MAX];
    size_t len;
} v380_rtsp_msg;

void audio_drop(v380_rtsp_client *c);
void audio_drop_keep_inflight(v380_rtsp_client *c);
bool audio_push(v380_rtsp_client *c, const uint8_t *frame, size_t len);
flush_err audio_send_head_tcp(v380_rtsp_client *c);
void client_close(v380_rtsp_server *rs, uint32_t idx, v380_loop *loop,
                  const char *reason);
void client_schedule(v380_rtsp_server *rs, uint32_t idx, v380_loop *loop);
void close_logged(int fd, const char *peer);
void close_track_udp(v380_rtsp_client *c, v380_rtsp_track *t, v380_loop *loop);
void close_udp_tracks(v380_rtsp_client *c, v380_loop *loop);
void complete_describe(v380_rtsp_server *rs, uint32_t id, v380_loop *loop);
bool ctrl_append(v380_rtsp_client *c, const uint8_t *data, size_t len);
flush_err ctrl_flush(v380_rtsp_client *c);
void flush(v380_rtsp_server *rs, uint32_t idx, v380_loop *loop);
flush_err flush_tcp(v380_rtsp_server *rs, v380_rtsp_client *c);
bool is_retry_errno(int err);
bool media_append(v380_rtsp_server *rs, v380_rtsp_client *c,
                  const uint8_t *frame, size_t len);
enq_err media_can_hold(const v380_rtsp_server *rs, const v380_rtsp_client *c,
                       size_t wire_bytes);
void media_drop(v380_rtsp_server *rs, v380_rtsp_client *c);
void media_drop_keep_inflight(v380_rtsp_server *rs, v380_rtsp_client *c);
flush_err media_finish_frame_tcp(v380_rtsp_server *rs, v380_rtsp_client *c);
bool msg_end(v380_rtsp_msg *m, size_t body_len);
bool msg_printf(v380_rtsp_msg *m, const char *fmt, ...) V380_PRINTF_FMT(2, 3);
void msg_send(v380_rtsp_server *rs, uint32_t idx, v380_loop *loop,
              const v380_rtsp_msg *m, const uint8_t *body, size_t body_len);
bool msg_session(v380_rtsp_msg *m, const v380_rtsp_client *c);
bool msg_simple(v380_rtsp_msg *m, unsigned code, const char *reason,
                const v380_rtsp_client *c, const v380_rtsp_request *req);
bool msg_start(v380_rtsp_msg *m, unsigned code, const char *reason,
               const v380_rtsp_request *req);
void notify_demand(const v380_rtsp_server *rs, uint32_t camera,
                   v380_stream_kind quality);
uint64_t now_ms(void);
uint64_t now_us(void);
void respond_simple(v380_rtsp_server *rs, uint32_t idx, v380_loop *loop,
                    const v380_rtsp_request *req, unsigned code,
                    const char *reason);
bool setup_transport(v380_rtsp_server *rs, uint32_t id, v380_loop *loop,
                     const v380_rtsp_request *req, v380_rtsp_track *t);
void slot_reset(v380_rtsp_client *c);
bool track_append(v380_rtsp_server *rs, v380_rtsp_client *c, size_t track,
                  const uint8_t *frame, size_t len);
flush_err track_flush(v380_rtsp_server *rs, v380_rtsp_client *c, size_t track);

#endif /* V380_RTSP_INTERNAL_H */
