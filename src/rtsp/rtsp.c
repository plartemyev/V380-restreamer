/* SPDX-License-Identifier: GPL-2.0-only */

/* RTSP server (PLAN.md sections 6.2, 10.4 and 11; RFC 2326). The service
 * routes listener, control-socket, UDP-RTCP, and timer events here; this
 * module owns the session table and the client send queues. The session,
 * its two tracks, the fan-out, and the liveness model are summarized in
 * include/v380/rtsp.h. */

#include "v380/rtsp.h"

#include "v380/assert.h"
#include "v380/log.h"
#include "v380/net.h"
#include "v380/sdp.h"
#include "v380/service.h"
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
    V380_RTSP_ENQ_OK = 0,    /* the whole access unit is queued */
    V380_RTSP_ENQ_FULL,      /* this client's video queue cannot hold it */
    V380_RTSP_ENQ_NO_POOL,   /* the shared chunk pool cannot hold it */
    V380_RTSP_ENQ_BAD        /* not Annex-B, or a reservation was wrong */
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

/* Mutual calls between lifecycle, queue, and timer helpers. None of them
 * calls back into its callers, so the call graph stays acyclic. */
static void client_close(v380_rtsp_server *rs, uint32_t idx, v380_loop *loop,
                         const char *reason);
static void flush(v380_rtsp_server *rs, uint32_t idx, v380_loop *loop);
static void client_schedule(v380_rtsp_server *rs, uint32_t idx,
                            v380_loop *loop);
static void complete_describe(v380_rtsp_server *rs, uint32_t id,
                              v380_loop *loop);
static void respond_simple(v380_rtsp_server *rs, uint32_t idx, v380_loop *loop,
                           const v380_rtsp_request *req, unsigned code,
                           const char *reason);

/* --- time ------------------------------------------------------------------
 */

/* Monotonic microseconds; 0 on the (unreachable after boot) clock
 * failure, the same recovery the camera module uses. */
static uint64_t now_us(void)
{
    struct timespec ts;
    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0) {
        return 0;
    }
    if (!V380_ASSERT((ts.tv_sec >= 0) && (ts.tv_nsec >= 0))) {
        return 0;
    }
    return ((uint64_t)ts.tv_sec * 1000000u) + ((uint64_t)ts.tv_nsec / 1000u);
}

static uint64_t now_ms(void)
{
    return now_us() / 1000u;
}

/* Wall-clock milliseconds since the Unix epoch, for RTCP NTP timestamps. */
static uint64_t ntp_ms(void)
{
    struct timespec ts;
    if ((clock_gettime(CLOCK_REALTIME, &ts) != 0) ||
        !V380_ASSERT(ts.tv_sec >= 0)) {
        return 0; /* advisory data only: report the epoch */
    }
    return ((uint64_t)ts.tv_sec * 1000u) + ((uint64_t)ts.tv_nsec / 1000000u);
}

static bool is_retry_errno(int err)
{
    return (err == EAGAIN) || (err == EWOULDBLOCK) || (err == EINTR);
}

/* --- chunk pool and media queue ------------------------------------------- */

/* Pure arithmetic: the caller holds an index the pool handed out. */
static uint8_t *chunk_ptr(const v380_rtsp_server *rs, uint16_t idx)
{
    return rs->pool + ((size_t)idx * (size_t)V380_RTSP_CHUNK_SIZE);
}

static bool pool_take(v380_rtsp_server *rs, uint16_t *idx)
{
    if (!V380_ASSERT(rs != NULL) || !V380_ASSERT(idx != NULL) ||
        !V380_ASSERT(rs->free_count <= V380_RTSP_POOL_CHUNKS)) {
        return false;
    }
    if (rs->free_count == 0u) {
        return false;
    }
    rs->free_count--;
    *idx = rs->free_chunks[rs->free_count];
    return true;
}

static void pool_give(v380_rtsp_server *rs, uint16_t idx)
{
    if (!V380_ASSERT(rs != NULL) || !V380_ASSERT(idx < V380_RTSP_POOL_CHUNKS) ||
        !V380_ASSERT(rs->free_count < V380_RTSP_POOL_CHUNKS)) {
        return;
    }
    rs->free_chunks[rs->free_count] = idx;
    rs->free_count++;
}

/* Reports whether the media queue can take wire_bytes without failing
 * halfway: enough ring slots and pool chunks for the worst case, in which
 * every chunk is left with less than one frame of slack. A shortage of the
 * shared pool is reported separately from this client's own queue limit. */
static enq_err media_can_hold(const v380_rtsp_server *rs,
                              const v380_rtsp_client *c, size_t wire_bytes)
{
    if (!V380_ASSERT(rs != NULL) || !V380_ASSERT(c != NULL) ||
        !V380_ASSERT(c->q_count <= V380_RTSP_QUEUE_CHUNKS)) {
        return V380_RTSP_ENQ_BAD;
    }
    const size_t guaranteed =
        (size_t)V380_RTSP_CHUNK_SIZE - (size_t)V380_RTP_WIRE_MAX + 1u;
    size_t worst = (wire_bytes / guaranteed) + 2u;
    if (((size_t)c->q_count + worst) > (size_t)V380_RTSP_QUEUE_CHUNKS) {
        return V380_RTSP_ENQ_FULL;
    }
    if (rs->free_count < worst) {
        return V380_RTSP_ENQ_NO_POOL;
    }
    return V380_RTSP_ENQ_OK;
}

/* Appends one interleaved frame (never larger than V380_RTP_WIRE_MAX). */
static bool media_append(v380_rtsp_server *rs, v380_rtsp_client *c,
                         const uint8_t *frame, size_t len)
{
    if (!V380_ASSERT(c != NULL) || !V380_ASSERT(frame != NULL) ||
        !V380_ASSERT((len > 0u) && (len <= (size_t)V380_RTP_WIRE_MAX)) ||
        !V380_ASSERT(c->q_count <= V380_RTSP_QUEUE_CHUNKS)) {
        return false;
    }
    size_t end = 0;
    bool fits = (c->q_count > 0u) && v380_util_size_add(c->q_used, len, &end) &&
                (end <= (size_t)V380_RTSP_CHUNK_SIZE);
    if (!fits) {
        uint16_t idx = 0;
        if ((c->q_count >= V380_RTSP_QUEUE_CHUNKS) || !pool_take(rs, &idx)) {
            return false; /* this client's 9 MiB, or the pool, is used up */
        }
        uint32_t slot = (c->q_head + c->q_count) % V380_RTSP_QUEUE_CHUNKS;
        c->q_chunks[slot] = idx;
        c->q_used_ring[slot] = 0u;
        c->q_count++;
        c->q_used = 0u;
    }
    uint32_t last_slot =
        (c->q_head + c->q_count - 1u) % V380_RTSP_QUEUE_CHUNKS;
    uint16_t last = c->q_chunks[last_slot];
    if (c->q_bytes == 0u) {
        c->queued_since_ms = now_ms(); /* the queue went non-empty */
    }
    (void)memcpy(chunk_ptr(rs, last) + c->q_used, frame, len);
    c->q_used += len;
    c->q_used_ring[last_slot] = (uint32_t)c->q_used;
    c->q_bytes += len;
    return true;
}

/* Releases the head chunk once it was sent completely. */
static void media_pop(v380_rtsp_server *rs, v380_rtsp_client *c)
{
    if (!V380_ASSERT((rs != NULL) && (c != NULL)) ||
        !V380_ASSERT(c->q_count > 0u)) {
        return; /* nothing queued: a pop would free a chunk twice */
    }
    pool_give(rs, c->q_chunks[c->q_head]);
    c->q_used_ring[c->q_head] = 0u;
    c->q_head = (c->q_head + 1u) % V380_RTSP_QUEUE_CHUNKS;
    c->q_count--;
    c->q_first = 0u;
    c->q_frame_end = 0u;
    if (c->q_count == 0u) {
        c->q_used = 0u;
        c->q_bytes = 0u; /* the queue is empty; keep the accounting exact */
    }
}

/* Drops every queued media chunk of a client and returns the chunks to
 * the pool: a client that is leaving cannot use them. */
static void media_drop(v380_rtsp_server *rs, v380_rtsp_client *c)
{
    if (!V380_ASSERT((rs != NULL) && (c != NULL)) ||
        !V380_ASSERT((c->q_count > 0u) || (c->q_bytes == 0u))) {
        return; /* bytes only exist while a chunk is queued */
    }
    while (c->q_count > 0u) {
        media_pop(rs, c);
    }
    /* q_bytes counts the unsent part of the dropped chunks. */
    c->q_bytes = 0u;
}

/* Bytes held by the head chunk, recorded when that chunk was filled. A
 * non-newest chunk is closed on a frame boundary and is usually not full,
 * so it must not be measured as a full chunk. */
static size_t media_head_used(const v380_rtsp_client *c)
{
    if (!V380_ASSERT(c != NULL) || !V380_ASSERT(c->q_count > 0u)) {
        return 0u; /* callers only ask while a chunk is queued */
    }
    return (size_t)c->q_used_ring[c->q_head];
}

/* Advances *frame_end across complete interleaved frames in head until it
 * reaches or passes first. Equal means a clean frame boundary; greater means
 * an interleaved frame is mid-write and must finish before any response or
 * audio frame enters the same TCP stream. */
static bool advance_frame_end(const uint8_t *head, size_t used, size_t first,
                              size_t *frame_end)
{
    if (!V380_ASSERT((head != NULL) && (frame_end != NULL)) ||
        !V380_ASSERT(first <= used)) {
        return false;
    }
    const size_t max_frames =
        (size_t)V380_RTSP_CHUNK_SIZE / (size_t)V380_RTP_INTERLEAVED_HEADER;
    for (size_t step = 0; (*frame_end < first) && (step < max_frames); step++) {
        if (!V380_ASSERT((used - *frame_end) >=
                         (size_t)V380_RTP_INTERLEAVED_HEADER)) {
            return false;
        }
        size_t flen = (size_t)V380_RTP_INTERLEAVED_HEADER +
                      (size_t)v380_rtp_frame_len(head + *frame_end);
        if (!V380_ASSERT((used - *frame_end) >= flen)) {
            return false;
        }
        *frame_end += flen;
    }
    return *frame_end >= first;
}

/* Finishes a single partially written TCP interleaved video frame so the
 * socket returns to a clean message boundary. */
static flush_err media_finish_frame_tcp(v380_rtsp_server *rs,
                                        v380_rtsp_client *c)
{
    if (!V380_ASSERT((rs != NULL) && (c != NULL)) ||
        !V380_ASSERT((c->fd >= 0) && (c->q_count > 0u)) ||
        !V380_ASSERT(c->q_frame_end > c->q_first)) {
        return V380_RTSP_FLUSH_ERROR;
    }
    size_t used = media_head_used(c);
    size_t want = c->q_frame_end - c->q_first;
    size_t remaining = want;
    v380_net_err rc = v380_net_write(
        c->fd, chunk_ptr(rs, c->q_chunks[c->q_head]) + c->q_first, &remaining);
    if (!V380_ASSERT(remaining <= want)) {
        return V380_RTSP_FLUSH_ERROR;
    }
    size_t sent = want - remaining;
    if (!V380_ASSERT(sent <= c->q_bytes)) {
        return V380_RTSP_FLUSH_ERROR;
    }
    c->q_first += sent;
    c->q_bytes -= sent;
    if (rc == V380_NET_ERROR) {
        return V380_RTSP_FLUSH_ERROR;
    }
    if (c->q_first == used) {
        media_pop(rs, c);
    }
    return V380_RTSP_FLUSH_OK;
}

static flush_err media_flush_tcp(v380_rtsp_server *rs, v380_rtsp_client *c)
{
    if (!V380_ASSERT((rs != NULL) && (c != NULL)) || !V380_ASSERT(c->fd >= 0)) {
        return V380_RTSP_FLUSH_ERROR;
    }
    for (int i = 0; (c->q_count > 0u) && (i < V380_RTSP_MAX_WRITES_PER_WAKE);
         i++) {
        size_t used = media_head_used(c);
        const uint8_t *head = chunk_ptr(rs, c->q_chunks[c->q_head]);
        size_t remaining = used - c->q_first;
        v380_net_err rc = v380_net_write(c->fd, head + c->q_first, &remaining);
        if (!V380_ASSERT(remaining <= used)) {
            return V380_RTSP_FLUSH_ERROR;
        }
        size_t sent = (used - c->q_first) - remaining;
        if (!V380_ASSERT(sent <= c->q_bytes)) {
            return V380_RTSP_FLUSH_ERROR;
        }
        c->q_first += sent;
        c->q_bytes -= sent;
        if (rc == V380_NET_ERROR) {
            return V380_RTSP_FLUSH_ERROR;
        }
        if (c->q_first < used) {
            return advance_frame_end(head, used, c->q_first, &c->q_frame_end)
                       ? V380_RTSP_FLUSH_OK
                       : V380_RTSP_FLUSH_ERROR;
        }
        media_pop(rs, c);
    }
    return V380_RTSP_FLUSH_OK;
}

/* Sends queued video frames of a UDP session from the video track's
 * sockets to the client's port pair. */
static flush_err media_flush_udp(v380_rtsp_server *rs, v380_rtsp_client *c,
                                 const v380_rtsp_track *t)
{
    if (!V380_ASSERT((rs != NULL) && (c != NULL) && (t != NULL)) ||
        !V380_ASSERT((t->rtp_fd >= 0) && (t->rtcp_fd >= 0))) {
        return V380_RTSP_FLUSH_ERROR;
    }
    for (int i = 0; (c->q_count > 0u) && (i < V380_RTSP_MAX_UDP_SENDS_PER_WAKE);
         i++) {
        size_t used = media_head_used(c);
        const uint8_t *f = chunk_ptr(rs, c->q_chunks[c->q_head]) + c->q_first;
        if (!V380_ASSERT((used - c->q_first) >= V380_RTP_INTERLEAVED_HEADER)) {
            return V380_RTSP_FLUSH_ERROR;
        }
        size_t len = (size_t)v380_rtp_frame_len(f);
        size_t total = V380_RTP_INTERLEAVED_HEADER + len;
        if (!V380_ASSERT(total <= (used - c->q_first))) {
            return V380_RTSP_FLUSH_ERROR;
        }
        bool rtcp = (v380_rtp_frame_channel(f) == t->rtcp_channel);
        const struct sockaddr *to =
            (const struct sockaddr *)(rtcp ? &t->rtcp_peer : &t->peer);
        ssize_t n = sendto(rtcp ? t->rtcp_fd : t->rtp_fd,
                           f + V380_RTP_INTERLEAVED_HEADER, len, 0, to,
                           v380_net_sockaddr_len(to));
        if (n < 0) {
            return is_retry_errno(errno) ? V380_RTSP_FLUSH_OK
                                         : V380_RTSP_FLUSH_ERROR;
        }
        /* A datagram is sent whole or not at all. */
        if (!V380_ASSERT((size_t)n == len)) {
            return V380_RTSP_FLUSH_ERROR;
        }
        if (!V380_ASSERT(total <= c->q_bytes)) {
            return V380_RTSP_FLUSH_ERROR;
        }
        c->q_first += total;
        c->q_bytes -= total;
        if (c->q_first == used) {
            media_pop(rs, c);
        }
    }
    return V380_RTSP_FLUSH_OK;
}

/* --- audio queue and track queues ------------------------------------------
 */

/* Appends one interleaved frame of the audio track; false when the queue is
 * full. */
static bool audio_push(v380_rtsp_client *c, const uint8_t *frame, size_t len)
{
    if (!V380_ASSERT(c != NULL) || !V380_ASSERT(frame != NULL) ||
        !V380_ASSERT((len > 0u) &&
                     (len <= (size_t)V380_RTSP_AUDIO_FRAME_MAX)) ||
        !V380_ASSERT(c->audio_count <= V380_RTSP_AUDIO_Q_PACKETS)) {
        return false;
    }
    if (c->audio_count == V380_RTSP_AUDIO_Q_PACKETS) {
        return false; /* full: audio is dropped, never the video chunks */
    }
    uint32_t slot =
        (c->audio_head + c->audio_count) % V380_RTSP_AUDIO_Q_PACKETS;
    (void)memcpy(c->audio_q[slot].frame, frame, len);
    c->audio_q[slot].len = (uint16_t)len;
    c->audio_q[slot].sent = 0u;
    c->audio_count++;
    return true;
}

/* Drops the queued audio of a client that is leaving. */
static void audio_drop(v380_rtsp_client *c)
{
    if (!V380_ASSERT(c != NULL)) {
        return;
    }
    c->audio_head = 0u;
    c->audio_count = 0u;
}

/* Drops every queued audio slot behind an in-flight TCP interleaved frame,
 * keeping only that slot's unsent tail so TCP framing stays intact. */
static void audio_drop_keep_inflight(v380_rtsp_client *c)
{
    if (!V380_ASSERT(c != NULL)) {
        return;
    }
    if ((c->transport == V380_RTSP_TR_TCP) && (c->audio_count > 0u) &&
        (c->audio_q[c->audio_head].sent > 0u)) {
        c->audio_count = 1u;
        return;
    }
    audio_drop(c);
}

/* Sends the remaining bytes of the head audio slot over TCP; returns OK once
 * complete or would-block, popping the slot on completion. */
static flush_err audio_send_head_tcp(v380_rtsp_client *c)
{
    if (!V380_ASSERT((c != NULL) && (c->fd >= 0)) ||
        !V380_ASSERT(c->audio_count > 0u)) {
        return V380_RTSP_FLUSH_ERROR;
    }
    v380_rtsp_audio_slot *s = &c->audio_q[c->audio_head];
    size_t pending = (size_t)s->len - (size_t)s->sent;
    v380_net_err rc = v380_net_write(c->fd, s->frame + s->sent, &pending);
    if (!V380_ASSERT(pending <= ((size_t)s->len - (size_t)s->sent))) {
        return V380_RTSP_FLUSH_ERROR;
    }
    size_t sent = ((size_t)s->len - (size_t)s->sent) - pending;
    if (!V380_ASSERT((size_t)s->sent + sent <= (size_t)s->len)) {
        return V380_RTSP_FLUSH_ERROR;
    }
    s->sent = (uint16_t)((size_t)s->sent + sent);
    if (s->sent < s->len) {
        return (rc == V380_NET_ERROR) ? V380_RTSP_FLUSH_ERROR
                                      : V380_RTSP_FLUSH_OK;
    }
    s->sent = 0u;
    c->audio_head = (c->audio_head + 1u) % V380_RTSP_AUDIO_Q_PACKETS;
    c->audio_count--;
    return V380_RTSP_FLUSH_OK;
}

static flush_err audio_flush_tcp(v380_rtsp_client *c)
{
    if (!V380_ASSERT((c != NULL) && (c->fd >= 0))) {
        return V380_RTSP_FLUSH_ERROR;
    }
    for (int i = 0; (c->audio_count > 0u) &&
                    (i < V380_RTSP_MAX_AUDIO_SENDS_PER_WAKE);
         i++) {
        flush_err rc = audio_send_head_tcp(c);
        if (rc != V380_RTSP_FLUSH_OK) {
            return rc;
        }
        if ((c->audio_count > 0u) && (c->audio_q[c->audio_head].sent > 0u)) {
            return V380_RTSP_FLUSH_OK; /* partial write; wait for EPOLLOUT */
        }
    }
    return V380_RTSP_FLUSH_OK;
}

/* Sends queued audio frames from the audio track's sockets to the client's
 * port pair. */
static flush_err audio_flush_udp(v380_rtsp_client *c,
                                 const v380_rtsp_track *t)
{
    if (!V380_ASSERT((c != NULL) && (t != NULL)) ||
        !V380_ASSERT((t->rtp_fd >= 0) && (t->rtcp_fd >= 0))) {
        return V380_RTSP_FLUSH_ERROR;
    }
    for (int i = 0; (c->audio_count > 0u) &&
                    (i < V380_RTSP_MAX_AUDIO_SENDS_PER_WAKE);
         i++) {
        const v380_rtsp_audio_slot *s = &c->audio_q[c->audio_head];
        size_t len = (size_t)v380_rtp_frame_len(s->frame);
        if (!V380_ASSERT((size_t)s->len ==
                         (V380_RTP_INTERLEAVED_HEADER + len))) {
            return V380_RTSP_FLUSH_ERROR;
        }
        bool rtcp = (v380_rtp_frame_channel(s->frame) == t->rtcp_channel);
        const struct sockaddr *to =
            (const struct sockaddr *)(rtcp ? &t->rtcp_peer : &t->peer);
        ssize_t n = sendto(rtcp ? t->rtcp_fd : t->rtp_fd,
                           s->frame + V380_RTP_INTERLEAVED_HEADER, len, 0, to,
                           v380_net_sockaddr_len(to));
        if (n < 0) {
            return is_retry_errno(errno) ? V380_RTSP_FLUSH_OK
                                         : V380_RTSP_FLUSH_ERROR;
        }
        /* A datagram is sent whole or not at all. */
        if (!V380_ASSERT((size_t)n == len)) {
            return V380_RTSP_FLUSH_ERROR;
        }
        c->audio_head = (c->audio_head + 1u) % V380_RTSP_AUDIO_Q_PACKETS;
        c->audio_count--;
    }
    return V380_RTSP_FLUSH_OK;
}

/* Appends one interleaved frame to the send queue of a track: the chunk
 * ring for the video, the audio ring for the audio. */
static bool track_append(v380_rtsp_server *rs, v380_rtsp_client *c,
                         size_t track, const uint8_t *frame, size_t len)
{
    if (!V380_ASSERT((rs != NULL) && (c != NULL) && (frame != NULL)) ||
        !V380_ASSERT(track < (size_t)V380_RTSP_TRACKS)) {
        return false;
    }
    if (track == (size_t)V380_RTSP_TRACK_AUDIO) {
        return audio_push(c, frame, len);
    }
    return media_append(rs, c, frame, len);
}

/* Sends what the queue of a set-up track and its sockets take now. */
static flush_err track_flush(v380_rtsp_server *rs, v380_rtsp_client *c,
                             size_t track)
{
    if (!V380_ASSERT((rs != NULL) && (c != NULL)) ||
        !V380_ASSERT(track < (size_t)V380_RTSP_TRACKS)) {
        return V380_RTSP_FLUSH_ERROR;
    }
    bool audio = (track == (size_t)V380_RTSP_TRACK_AUDIO);
    if (!c->track[track].set_up) {
        return V380_RTSP_FLUSH_OK; /* nothing was ever queued here */
    }
    if (c->transport == V380_RTSP_TR_TCP) {
        return audio ? audio_flush_tcp(c) : media_flush_tcp(rs, c);
    }
    return audio ? audio_flush_udp(c, &c->track[track])
                 : media_flush_udp(rs, c, &c->track[track]);
}

/* --- control queue ---------------------------------------------------------
 */

static bool ctrl_append(v380_rtsp_client *c, const uint8_t *data, size_t len)
{
    if (!V380_ASSERT(c != NULL) || !V380_ASSERT(data != NULL) ||
        !V380_ASSERT(c->ctrl_len <= sizeof(c->ctrl))) {
        return false;
    }
    size_t end = 0;
    if (!v380_util_size_add(c->ctrl_len, len, &end) ||
        (end > sizeof(c->ctrl))) {
        return false;
    }
    (void)memcpy(c->ctrl + c->ctrl_len, data, len);
    c->ctrl_len = end;
    return true;
}

static flush_err ctrl_flush(v380_rtsp_client *c)
{
    if (!V380_ASSERT(c != NULL)) {
        return V380_RTSP_FLUSH_ERROR;
    }
    if (c->ctrl_len == 0u) {
        return V380_RTSP_FLUSH_OK;
    }
    size_t remaining = c->ctrl_len;
    v380_net_err rc = v380_net_write(c->fd, c->ctrl, &remaining);
    if (!V380_ASSERT(remaining <= c->ctrl_len)) {
        return V380_RTSP_FLUSH_ERROR;
    }
    size_t sent = c->ctrl_len - remaining;
    if (sent > 0u) {
        (void)memmove(c->ctrl, c->ctrl + sent, remaining);
        c->ctrl_len = remaining;
    }
    return (rc == V380_NET_ERROR) ? V380_RTSP_FLUSH_ERROR : V380_RTSP_FLUSH_OK;
}

/* --- responses -------------------------------------------------------------
 */

/* Appends formatted text; a message that would not fit is reported as
 * failure so no response is ever sent truncated. */
static bool msg_printf(v380_rtsp_msg *m, const char *fmt, ...)
    V380_PRINTF_FMT(2, 3);

static bool msg_printf(v380_rtsp_msg *m, const char *fmt, ...)
{
    if (!V380_ASSERT(m != NULL) || !V380_ASSERT(fmt != NULL) ||
        !V380_ASSERT(m->len < sizeof(m->buf))) {
        return false;
    }
    va_list ap;
    va_start(ap, fmt);
    int n = vsnprintf(m->buf + m->len, sizeof(m->buf) - m->len, fmt, ap);
    va_end(ap);
    if (!V380_ASSERT(n >= 0) || ((size_t)n >= sizeof(m->buf) - m->len)) {
        return false;
    }
    m->len += (size_t)n;
    return true;
}

/* Status line and CSeq (a request without CSeq still gets its answer). */
static bool msg_start(v380_rtsp_msg *m, unsigned code, const char *reason,
                      const v380_rtsp_request *req)
{
    if (!V380_ASSERT(m != NULL) || !V380_ASSERT(reason != NULL) ||
        !V380_ASSERT(req != NULL)) {
        return false;
    }
    if (!msg_printf(m, "RTSP/1.0 %u %s\r\n", code, reason)) {
        return false;
    }
    return !req->has_cseq || msg_printf(m, "CSeq: %u\r\n", req->cseq);
}

/* Session header of an established session. */
static bool msg_session(v380_rtsp_msg *m, const v380_rtsp_client *c)
{
    if (!V380_ASSERT((m != NULL) && (c != NULL)) ||
        !V380_ASSERT(c->session[0] != '\0')) {
        return false; /* no session was ever established */
    }
    return msg_printf(m, "Session: %s;timeout=%u\r\n", c->session,
                      V380_RTSP_SESSION_TIMEOUT_MS / 1000u);
}

/* Ends the headers; Content-Length announces the body that follows. */
static bool msg_end(v380_rtsp_msg *m, size_t body_len)
{
    if (!V380_ASSERT(m != NULL)) {
        return false;
    }
    return msg_printf(m, "Content-Length: %zu\r\n\r\n", body_len);
}

/* Queues one response (head, then body) and starts sending it. A client
 * whose control queue cannot hold the answer is closed. */
static void msg_send(v380_rtsp_server *rs, uint32_t idx, v380_loop *loop,
                     const v380_rtsp_msg *m, const uint8_t *body,
                     size_t body_len)
{
    if (!V380_ASSERT(rs != NULL) || !V380_ASSERT(loop != NULL) ||
        !V380_ASSERT(idx < V380_RTSP_MAX_CLIENTS) || !V380_ASSERT(m != NULL) ||
        !V380_ASSERT((body != NULL) || (body_len == 0u))) {
        return;
    }
    v380_rtsp_client *c = &rs->clients[idx];
    size_t total = 0;
    if (!v380_util_size_add(m->len, body_len, &total) ||
        (total > sizeof(c->ctrl)) ||
        !ctrl_append(c, (const uint8_t *)m->buf, m->len)) {
        client_close(rs, idx, loop, "response_queue_full");
        return;
    }
    if ((body_len > 0u) && !ctrl_append(c, body, body_len)) {
        client_close(rs, idx, loop, "response_queue_full");
        return;
    }
    flush(rs, idx, loop);
}

/* Builds the response to a request that needs no body. */
static bool msg_simple(v380_rtsp_msg *m, unsigned code, const char *reason,
                       const v380_rtsp_client *c, const v380_rtsp_request *req)
{
    if (!V380_ASSERT((m != NULL) && (c != NULL) && (req != NULL))) {
        return false;
    }
    m->len = 0u;
    return msg_start(m, code, reason, req) &&
           (!c->bound || msg_session(m, c)) && msg_end(m, 0u);
}

/* The response to any request without a body. */
static void respond_simple(v380_rtsp_server *rs, uint32_t idx, v380_loop *loop,
                           const v380_rtsp_request *req, unsigned code,
                           const char *reason)
{
    v380_rtsp_msg m;
    if (!V380_ASSERT((rs != NULL) && (loop != NULL) && (req != NULL)) ||
        !V380_ASSERT(idx < V380_RTSP_MAX_CLIENTS)) {
        return;
    }
    if (!msg_simple(&m, code, reason, &rs->clients[idx], req)) {
        client_close(rs, idx, loop, "response_failed");
        return;
    }
    msg_send(rs, idx, loop, &m, NULL, 0u);
}

/* --- lifecycle -------------------------------------------------------------
 */

/* Closes one descriptor of a client. A failed close is only logged. */
static void close_logged(int fd, const char *peer)
{
    if ((fd >= 0) && (v380_net_close(fd) != V380_NET_OK)) {
        v380_log(V380_LOG_DEBUG, V380_RTSP_COMPONENT, "close_failed", "peer=%s",
                 peer);
    }
}

/* Returns a slot to the free state. */
static void slot_reset(v380_rtsp_client *c)
{
    if (!V380_ASSERT(c != NULL)) {
        return;
    }
    (void)memset(c, 0, sizeof(*c));
    c->fd = -1;
    c->watch = -1;
    c->timer = -1;
    for (size_t track = 0; track < (size_t)V380_RTSP_TRACKS; track++) {
        c->track[track].rtp_fd = -1;
        c->track[track].rtcp_fd = -1;
        c->track[track].rtcp_watch = -1;
    }
    c->state = V380_RTSP_CS_FREE;
}

/* RTCP BYE for a track of a session that was playing (PLAN.md 11.4). */
static void send_bye(v380_rtsp_server *rs, v380_rtsp_client *c, size_t track)
{
    if (!V380_ASSERT((rs != NULL) && (c != NULL)) ||
        !V380_ASSERT(track < (size_t)V380_RTSP_TRACKS) ||
        !V380_ASSERT(c->track[track].set_up)) {
        return; /* only a playing track was ever sent media */
    }
    const v380_rtsp_track *t = &c->track[track];
    uint8_t frame[V380_RTP_INTERLEAVED_HEADER + V380_RTCP_BYE_BYTES];
    v380_rtp_buf b = {frame, sizeof(frame), 0};
    if (v380_rtp_rtcp_bye(&b, t->ssrc, t->rtcp_channel)) {
        /* Best effort: a full queue drops the BYE. */
        (void)track_append(rs, c, track, frame, b.len);
    }
}

static void set_out_interest(v380_rtsp_server *rs, uint32_t idx,
                             v380_loop *loop, bool want)
{
    v380_rtsp_client *c = &rs->clients[idx];
    if (c->want_out == want) {
        return;
    }
    if (!V380_ASSERT((rs != NULL) && (loop != NULL)) ||
        !V380_ASSERT(c->watch >= 0) ||
        (v380_loop_watch_set(loop, c->watch,
                             want ? (V380_LO_IN | V380_LO_OUT) : V380_LO_IN) !=
         0)) {
        client_close(rs, idx, loop, "watch_failed");
        return;
    }
    c->want_out = want;
}

/* Flushes a TCP-interleaved session while preserving exact framing boundaries:
 * an already-started audio or video "$" frame finishes completely before any
 * response or other track writes to the same TCP socket. */
static flush_err flush_tcp(v380_rtsp_server *rs, v380_rtsp_client *c)
{
    if (!V380_ASSERT((rs != NULL) && (c != NULL))) {
        return V380_RTSP_FLUSH_ERROR;
    }
    if ((c->audio_count > 0u) && (c->audio_q[c->audio_head].sent > 0u)) {
        flush_err rc = audio_send_head_tcp(c);
        if ((rc != V380_RTSP_FLUSH_OK) ||
            ((c->audio_count > 0u) && (c->audio_q[c->audio_head].sent > 0u))) {
            return rc;
        }
    }
    if ((c->q_count > 0u) && (c->q_frame_end > c->q_first)) {
        flush_err rc = media_finish_frame_tcp(rs, c);
        if ((rc != V380_RTSP_FLUSH_OK) ||
            ((c->q_count > 0u) && (c->q_frame_end > c->q_first))) {
            return rc;
        }
    }
    flush_err rc = ctrl_flush(c);
    if ((rc != V380_RTSP_FLUSH_OK) || (c->ctrl_len > 0u)) {
        return rc;
    }
    rc = track_flush(rs, c, (size_t)V380_RTSP_TRACK_VIDEO);
    if ((rc != V380_RTSP_FLUSH_OK) || (c->q_count > 0u)) {
        return rc;
    }
    return track_flush(rs, c, (size_t)V380_RTSP_TRACK_AUDIO);
}

/* Sends what the sockets take now, responses first (a PLAY answer must
 * precede the first RTP packet). Closes the client on a socket error. */
static void flush(v380_rtsp_server *rs, uint32_t idx, v380_loop *loop)
{
    if (!V380_ASSERT((rs != NULL) && (loop != NULL)) ||
        !V380_ASSERT(idx < V380_RTSP_MAX_CLIENTS)) {
        return;
    }
    v380_rtsp_client *c = &rs->clients[idx];
    bool tcp = (c->transport == V380_RTSP_TR_TCP);
    /* Media is only ever queued behind a transport. */
    if (!V380_ASSERT(((c->q_count == 0u) && (c->audio_count == 0u)) ||
                     (c->transport != V380_RTSP_TR_NONE))) {
        media_drop(rs, c);
        audio_drop(c);
        client_close(rs, idx, loop, "queue_without_transport");
        return;
    }
    flush_err rc;
    if (tcp) {
        rc = flush_tcp(rs, c);
    } else {
        rc = ctrl_flush(c);
        if ((rc == V380_RTSP_FLUSH_OK) && (c->ctrl_len == 0u)) {
            rc = track_flush(rs, c, (size_t)V380_RTSP_TRACK_VIDEO);
            if (rc == V380_RTSP_FLUSH_OK) {
                rc = track_flush(rs, c, (size_t)V380_RTSP_TRACK_AUDIO);
            }
        }
    }
    if (rc != V380_RTSP_FLUSH_OK) {
        client_close(rs, idx, loop, "send_error");
        return;
    }
    set_out_interest(rs, idx, loop,
                     (c->ctrl_len > 0u) ||
                         (tcp &&
                          ((c->q_bytes > 0u) || (c->audio_count > 0u))));
}

/* Releases the UDP socket pair of a track (also when its SETUP repeats or
 * moves the session to TCP). */
static void close_track_udp(v380_rtsp_client *c, v380_rtsp_track *t,
                            v380_loop *loop)
{
    if (!V380_ASSERT((c != NULL) && (t != NULL) && (loop != NULL))) {
        return;
    }
    if (t->rtcp_watch >= 0) {
        v380_loop_unwatch(loop, t->rtcp_watch);
        t->rtcp_watch = -1;
    }
    close_logged(t->rtp_fd, c->peer_ip);
    close_logged(t->rtcp_fd, c->peer_ip);
    t->rtp_fd = -1;
    t->rtcp_fd = -1;
}

/* Releases the UDP sockets of every track of a client. */
static void close_udp_tracks(v380_rtsp_client *c, v380_loop *loop)
{
    if (!V380_ASSERT((c != NULL) && (loop != NULL))) {
        return;
    }
    for (size_t track = 0; track < (size_t)V380_RTSP_TRACKS; track++) {
        close_track_udp(c, &c->track[track], loop);
    }
}

uint32_t v380_rtsp_client_count(const v380_rtsp_server *rs)
{
    if (!V380_ASSERT(rs != NULL)) {
        return 0u;
    }
    uint32_t count = 0u;
    for (uint32_t i = 0u; i < V380_RTSP_MAX_CLIENTS; i++) {
        if (rs->clients[i].active) {
            count++;
        }
    }
    return count;
}

uint32_t v380_rtsp_stream_clients(const v380_rtsp_server *rs, uint32_t camera,
                                  v380_stream_kind quality)
{
    if (!V380_ASSERT(rs != NULL) ||
        !V380_ASSERT(camera < V380_CONFIG_MAX_CAMERAS) ||
        !V380_ASSERT((quality == V380_STREAM_SD) ||
                     (quality == V380_STREAM_HD))) {
        return 0u;
    }
    uint32_t count = 0u;
    for (uint32_t i = 0u; i < V380_RTSP_MAX_CLIENTS; i++) {
        const v380_rtsp_client *c = &rs->clients[i];
        if (c->active && c->bound && (c->camera == camera) &&
            (c->quality == (size_t)quality)) {
            count++;
        }
    }
    return count;
}

/* Counts active clients currently demanding a camera stream: either bound to
 * it (READY/PLAYING) or waiting for its SDP parameter sets (wait_sdp). */
static uint32_t count_stream_demand(const v380_rtsp_server *rs, uint32_t camera,
                                    v380_stream_kind quality)
{
    if (!V380_ASSERT(rs != NULL) ||
        !V380_ASSERT(camera < V380_CONFIG_MAX_CAMERAS) ||
        !V380_ASSERT((quality == V380_STREAM_SD) ||
                     (quality == V380_STREAM_HD))) {
        return 0u;
    }
    uint32_t count = 0u;
    for (uint32_t i = 0u; i < V380_RTSP_MAX_CLIENTS; i++) {
        const v380_rtsp_client *c = &rs->clients[i];
        if (!c->active) {
            continue;
        }
        bool bound = c->bound && (c->camera == camera) &&
                     (c->quality == (size_t)quality);
        bool waiting = c->wait_sdp && (c->sdp_camera == camera) &&
                       (c->sdp_quality == quality);
        if (bound || waiting) {
            count++;
        }
    }
    return count;
}

static void notify_demand(const v380_rtsp_server *rs, uint32_t camera,
                          v380_stream_kind quality)
{
    if (!V380_ASSERT(rs != NULL) ||
        !V380_ASSERT(camera < V380_CONFIG_MAX_CAMERAS) ||
        !V380_ASSERT((quality == V380_STREAM_SD) ||
                     (quality == V380_STREAM_HD))) {
        return;
    }
    v380_service_stream_demand(camera, quality,
                               count_stream_demand(rs, camera, quality));
}

/* Releases a client slot: RTCP BYE for every track that was playing, then
 * timer, watchers, descriptors, and queued media. reason names the cause. */
static void client_close(v380_rtsp_server *rs, uint32_t idx, v380_loop *loop,
                         const char *reason)
{
    if (!V380_ASSERT(rs != NULL) || !V380_ASSERT(loop != NULL) ||
        !V380_ASSERT(reason != NULL) ||
        !V380_ASSERT(idx < V380_RTSP_MAX_CLIENTS)) {
        return;
    }
    v380_rtsp_client *c = &rs->clients[idx];
    if (!V380_ASSERT(c->active)) {
        return;
    }
    bool was_bound = c->bound;
    uint32_t cam = c->camera;
    v380_stream_kind qi = (v380_stream_kind)c->quality;
    bool was_wait = c->wait_sdp;
    uint32_t sdp_cam = c->sdp_camera;
    v380_stream_kind sdp_qi = c->sdp_quality;
    bool playing = (c->state == V380_RTSP_CS_PLAYING);
    if (playing) {
        for (size_t track = 0; track < (size_t)V380_RTSP_TRACKS; track++) {
            if (c->track[track].set_up) {
                send_bye(rs, c, track);
            }
        }
        /* Best effort only: the flush results have no recovery path. A
         * partly written TCP interleaved frame finishes before any queued
         * control response enters the same stream. */
        if (c->transport == V380_RTSP_TR_TCP) {
            (void)flush_tcp(rs, c);
        } else {
            (void)ctrl_flush(c);
            for (size_t track = 0; track < (size_t)V380_RTSP_TRACKS; track++) {
                (void)track_flush(rs, c, track);
            }
        }
    }
    if (c->timer >= 0) {
        v380_loop_timer_cancel(loop, c->timer);
    }
    if (c->watch >= 0) {
        v380_loop_unwatch(loop, c->watch);
    }
    close_logged(c->fd, c->peer_ip);
    close_udp_tracks(c, loop);
    media_drop(rs, c);
    audio_drop(c);
    uint64_t packets = c->track[0].packets + c->track[1].packets;
    uint64_t dropped = c->track[0].dropped + c->track[1].dropped;
    v380_log(playing ? V380_LOG_INFO : V380_LOG_DEBUG, V380_RTSP_COMPONENT,
             "closed",
             "client=%u peer=%s reason=%s requests=%llu "
             "packets=%llu dropped=%llu",
             idx, c->peer_ip, reason, (unsigned long long)c->requests,
             (unsigned long long)packets, (unsigned long long)dropped);
    slot_reset(c);
    if (was_bound) {
        notify_demand(rs, cam, qi);
    }
    if (was_wait && (!was_bound || (sdp_cam != cam) || (sdp_qi != qi))) {
        notify_demand(rs, sdp_cam, sdp_qi);
    }
}

/* --- timer -----------------------------------------------------------------
 */

/* Arms the client timer for the earliest due event: the end of the
 * DESCRIBE wait, the next sender report, or the session timeout. A client
 * whose timer cannot be armed is closed instead of staying unwatched. */
static void client_schedule(v380_rtsp_server *rs, uint32_t idx, v380_loop *loop)
{
    if (!V380_ASSERT((rs != NULL) && (loop != NULL)) ||
        !V380_ASSERT(idx < V380_RTSP_MAX_CLIENTS)) {
        return;
    }
    v380_rtsp_client *c = &rs->clients[idx];
    if (!V380_ASSERT(c->active)) {
        return;
    }
    if (c->timer >= 0) {
        v380_loop_timer_cancel(loop, c->timer);
        c->timer = -1;
    }
    uint64_t now = now_ms();
    uint64_t deadline = c->last_activity_ms + V380_RTSP_SESSION_TIMEOUT_MS;
    if ((c->state != V380_RTSP_CS_PLAYING) && (c->setup_deadline_ms != 0u) &&
        (c->setup_deadline_ms < deadline)) {
        deadline = c->setup_deadline_ms;
    }
    if (c->wait_sdp && (c->sdp_deadline_ms < deadline)) {
        deadline = c->sdp_deadline_ms;
    }
    if ((c->state == V380_RTSP_CS_PLAYING) && (c->sr_due_ms < deadline)) {
        deadline = c->sr_due_ms;
    }
    uint64_t delay = (deadline > now) ? (deadline - now) : 0u;
    if (!V380_ASSERT(delay <= (uint64_t)UINT32_MAX)) {
        delay = V380_RTSP_SESSION_TIMEOUT_MS;
    }
    c->timer =
        v380_loop_timer(loop, (uint32_t)delay, V380_LK_RTSP_TIMER, idx, 0u);
    if (c->timer < 0) {
        v380_log(V380_LOG_WARN, V380_RTSP_COMPONENT, "timer_failed",
                 "client=%u peer=%s errno=%d", idx, c->peer_ip, -c->timer);
        client_close(rs, idx, loop, "timer_failed");
    }
}

/* One sender report per set-up track, each under its own SSRC, every five
 * seconds while the session plays (PLAN.md section 11.4). */
static void send_sr(v380_rtsp_server *rs, uint32_t idx, v380_loop *loop)
{
    if (!V380_ASSERT((rs != NULL) && (loop != NULL)) ||
        !V380_ASSERT(idx < V380_RTSP_MAX_CLIENTS)) {
        return;
    }
    v380_rtsp_client *c = &rs->clients[idx];
    if (!V380_ASSERT(c->state == V380_RTSP_CS_PLAYING)) {
        return; /* reports describe a stream that is being sent */
    }
    uint64_t now = now_us();
    uint64_t ntp = ntp_ms();
    c->sr_due_ms = (now / 1000u) + V380_RTSP_SR_INTERVAL_MS;
    for (size_t track = 0; track < (size_t)V380_RTSP_TRACKS; track++) {
        v380_rtsp_track *t = &c->track[track];
        uint8_t frame[V380_RTP_INTERLEAVED_HEADER + V380_RTCP_SR_BYTES];
        v380_rtp_buf b = {frame, sizeof(frame), 0};
        if (!t->set_up) {
            continue; /* nothing is sent on this track */
        }
        /* The report maps the stream's timeline onto wall time, and its RTP
         * timestamp names the same instant as its NTP timestamp: the stream
         * clock's reading now (RFC 3550 section 6.4.1). A client that syncs
         * or schedules by reports then reads one mapping from every report.
         * The timestamp of the last packet sent, with the clock of now,
         * moved that mapping by the age of that packet, up to a frame. */
        uint32_t rtp = (track == (size_t)V380_RTSP_TRACK_AUDIO)
                           ? v380_rtp_audio_ts_from_us(now, 0u)
                           : v380_rtp_ts_from_us(now);
        if (!v380_rtp_rtcp_sr(&b, t->ssrc, t->rtcp_channel, ntp, rtp,
                              (uint32_t)t->packets, (uint32_t)t->octets) ||
            !track_append(rs, c, track, frame, b.len)) {
            continue; /* advisory traffic: retried at the next interval */
        }
    }
    flush(rs, idx, loop);
}

void v380_rtsp_on_timer(v380_rtsp_server *rs, uint32_t id, v380_loop *loop)
{
    if (!V380_ASSERT(rs != NULL) || !V380_ASSERT(loop != NULL) ||
        !V380_ASSERT(id < V380_RTSP_MAX_CLIENTS)) {
        return;
    }
    v380_rtsp_client *c = &rs->clients[id];
    if (!V380_ASSERT(c->active)) {
        return;
    }
    c->timer = -1; /* the fired handle is spent */
    uint64_t now = now_ms();
    if (c->wait_sdp && (now >= c->sdp_deadline_ms)) {
        complete_describe(rs, id, loop);
        if (!rs->clients[id].active) {
            return;
        }
    }
    if ((c->state != V380_RTSP_CS_PLAYING) && (c->setup_deadline_ms != 0u) &&
        (now >= c->setup_deadline_ms)) {
        v380_log(V380_LOG_INFO, V380_RTSP_COMPONENT, "session_timeout",
                 "client=%u peer=%s reason=setup", id, c->peer_ip);
        client_close(rs, id, loop, "session_timeout");
        return;
    }
    if ((now - c->last_activity_ms) >= V380_RTSP_SESSION_TIMEOUT_MS) {
        v380_log(V380_LOG_INFO, V380_RTSP_COMPONENT, "session_timeout",
                 "client=%u peer=%s", id, c->peer_ip);
        client_close(rs, id, loop, "session_timeout");
        return;
    }
    if ((c->state == V380_RTSP_CS_PLAYING) && (now >= c->sr_due_ms)) {
        send_sr(rs, id, loop);
        if (!rs->clients[id].active) {
            return;
        }
    }
    client_schedule(rs, id, loop);
}

/* --- fan-out ---------------------------------------------------------------
 */

v380_rtsp_qdec v380_rtsp_queue_decision(uint64_t age_ms, bool keyframe)
{
    if (age_ms > (uint64_t)V380_RTSP_SLOW_CLIENT_MS) {
        return V380_RTSP_Q_SLOW;
    }
    if (!keyframe && (age_ms > (uint64_t)V380_RTSP_QUEUE_STALE_MS)) {
        return V380_RTSP_Q_DROP;
    }
    return V380_RTSP_Q_SEND;
}

/* One single NAL unit packet into the media queue. */
static bool append_single(v380_rtsp_server *rs, v380_rtsp_client *c,
                          v380_rtp_stream *s, const uint8_t *nal,
                          size_t nal_len, bool marker)
{
    if (!V380_ASSERT((rs != NULL) && (c != NULL) && (s != NULL) &&
                     (nal != NULL))) {
        return false;
    }
    uint8_t frame[V380_RTP_WIRE_MAX];
    v380_rtp_buf b = {frame, sizeof(frame), 0};
    return v380_rtp_put_single(&b, s, nal, nal_len, marker) &&
           media_append(rs, c, frame, b.len);
}

/* Appends the packets of one access unit to the media queue. */
static bool append_au(v380_rtsp_server *rs, v380_rtsp_client *c,
                      const uint8_t *au, size_t len, v380_rtp_stream *s)
{
    if (!V380_ASSERT((rs != NULL) && (c != NULL) && (s != NULL) &&
                     (au != NULL))) {
        return false;
    }
    v380_rtp_enc enc;
    v380_rtp_enc_init(&enc, au, len);
    for (size_t packets = 0; packets <= len; packets++) {
        uint8_t frame[V380_RTP_WIRE_MAX];
        v380_rtp_buf b = {frame, sizeof(frame), 0};
        v380_rtp_step stp = v380_rtp_next(&enc, &b, s);
        if (stp == V380_RTP_STEP_DONE) {
            return true;
        }
        /* The space was reserved up front, so anything but a packet here
         * is a logic error; the caller resynchronizes the client. */
        if (!V380_ASSERT((stp == V380_RTP_STEP_PACKET) &&
                         media_append(rs, c, frame, b.len))) {
            return false;
        }
    }
    return false; /* unreachable: every packet carries at least one byte */
}

/* Queues one access unit, preceded by the cached SPS/PPS when this is
 * the client's keyframe and the unit carries no parameter sets. */
static enq_err enqueue_au(v380_rtsp_server *rs, v380_rtsp_client *c,
                          const uint8_t *au, size_t len,
                          const v380_h264_info *info, uint32_t ts)
{
    v380_rtsp_track *t = &c->track[V380_RTSP_TRACK_VIDEO];
    if (!V380_ASSERT(c->camera < V380_CONFIG_MAX_CAMERAS) ||
        !V380_ASSERT(c->quality < V380_STREAM_COUNT) ||
        !V380_ASSERT(t->set_up)) {
        return V380_RTSP_ENQ_BAD;
    }
    const v380_camera_stream *st = &rs->cams[c->camera].streams[c->quality];
    bool params =
        !t->keyed && !(info->has_sps && info->has_pps) && st->h264.valid;
    size_t need = 0;
    size_t prefix = 0;
    if (!v380_rtp_au_bytes(au, len, &need) ||
        (params &&
         (!v380_rtp_params_bytes(st->h264.sps_len, st->h264.pps_len, &prefix) ||
          !v380_util_size_add(need, prefix, &need)))) {
        return V380_RTSP_ENQ_BAD;
    }
    enq_err hold = media_can_hold(rs, c, need);
    if (hold != V380_RTSP_ENQ_OK) {
        return hold;
    }
    uint32_t before = t->seq;
    v380_rtp_stream s = {t->ssrc, t->seq, ts, t->rtp_channel};
    bool ok =
        !params ||
        (append_single(rs, c, &s, st->h264.sps, st->h264.sps_len, false) &&
         append_single(rs, c, &s, st->h264.pps, st->h264.pps_len, false));
    ok = ok && append_au(rs, c, au, len, &s);
    uint32_t added = (uint32_t)(s.seq - before);
    t->packets += added;
    rs->stream_stats[c->camera][c->quality].video_packets += added;
    t->seq = s.seq;
    if (!ok) {
        t->keyed = false; /* a partial unit: restart at the next keyframe */
        return V380_RTSP_ENQ_BAD;
    }
    t->octets += len + (params ? st->h264.sps_len + st->h264.pps_len : 0u);
    t->keyed = true;
    return V380_RTSP_ENQ_OK;
}

/* Drops one video unit for a client: the track restarts at the next
 * keyframe because the dropped unit broke the decodable sequence. */
static void drop_video_unit(v380_rtsp_server *rs, v380_rtsp_client *c,
                            v380_rtsp_track *t)
{
    if (!V380_ASSERT(rs != NULL) || !V380_ASSERT(c != NULL) ||
        !V380_ASSERT(t != NULL) ||
        !V380_ASSERT(c->camera < V380_CONFIG_MAX_CAMERAS) ||
        !V380_ASSERT(c->quality < V380_STREAM_COUNT)) {
        return;
    }
    t->keyed = false;
    t->dropped++;
    rs->stream_stats[c->camera][c->quality].video_dropped++;
}

static void send_au(v380_rtsp_server *rs, uint32_t idx, v380_loop *loop,
                    const uint8_t *au, size_t len, const v380_h264_info *info,
                    bool key, uint32_t ts, uint64_t now)
{
    if (!V380_ASSERT((rs != NULL) && (loop != NULL) && (au != NULL) &&
                     (info != NULL)) ||
        !V380_ASSERT(idx < V380_RTSP_MAX_CLIENTS)) {
        return;
    }
    v380_rtsp_client *c = &rs->clients[idx];
    v380_rtsp_track *t = &c->track[V380_RTSP_TRACK_VIDEO];
    if (!t->keyed && !key) {
        return; /* keyframe gating: never join mid-GOP */
    }
    uint64_t age = (c->q_bytes > 0u) ? (now - c->queued_since_ms) : 0u;
    v380_rtsp_qdec dec = v380_rtsp_queue_decision(age, key);
    if (dec == V380_RTSP_Q_DROP) {
        drop_video_unit(rs, c, t);
        return;
    }
    if (dec == V380_RTSP_Q_SLOW) {
        rs->stats.slow_clients++;
        v380_log(V380_LOG_WARN, V380_RTSP_COMPONENT, "client_slow",
                 "client=%u peer=%s camera=%s queued_ms=%llu", idx, c->peer_ip,
                 rs->cams[c->camera].cfg->name, (unsigned long long)age);
        client_close(rs, idx, loop, "client_slow");
        return;
    }
    enq_err rc = enqueue_au(rs, c, au, len, info, ts);
    if (rc == V380_RTSP_ENQ_OK) {
        flush(rs, idx, loop);
        return;
    }
    if ((rc == V380_RTSP_ENQ_NO_POOL) || !key) {
        /* Pool pressure or a non-keyframe on a full queue loses the unit,
         * never the client: its session resumes at the next keyframe. */
        drop_video_unit(rs, c, t);
        return;
    }
    rs->stats.slow_clients++;
    v380_log(V380_LOG_WARN, V380_RTSP_COMPONENT, "queue_full",
             "client=%u peer=%s camera=%s bytes=%zu", idx, c->peer_ip,
             rs->cams[c->camera].cfg->name, len);
    client_close(rs, idx, loop, "queue_full");
}

/* Name of a timeline adjustment for the log. */
static const char *adjust_name(v380_rtp_timeline_adjust adjust)
{
    switch (adjust) {
    case V380_RTP_TL_ADJUST_PULL_DOWN:
        return "pull_down";
    case V380_RTP_TL_ADJUST_REANCHOR:
        return "reanchor";
    case V380_RTP_TL_ADJUST_STEP:
        return "step";
    case V380_RTP_TL_ADJUST_NONE:
        break;
    }
    return "none";
}

/* Logs what the timeline of a stream went through: the abandonment of its
 * capture clock once per camera session (the stream then carries
 * publish-clock timestamps until it reconnects), and every adjustment of the
 * anchor as it happens, which tells a capture clock that steps from a link
 * that changes. */
static void report_timeline(v380_rtsp_server *rs, uint32_t camera,
                            v380_stream_kind quality, v380_rtp_timeline *tl)
{
    if (!V380_ASSERT((rs != NULL) && (tl != NULL)) ||
        !V380_ASSERT(camera < rs->cam_count)) {
        return;
    }
    if (tl->broken && !tl->reported) {
        tl->reported = true;
        v380_log(V380_LOG_WARN, V380_RTSP_COMPONENT, "capture_clock_unusable",
                 "camera=%s stream=%s timestamps=publish_clock",
                 rs->cams[camera].cfg->name, v380_stream_name(quality));
    }
    if (tl->adjust == V380_RTP_TL_ADJUST_NONE) {
        return;
    }
    v380_log(V380_LOG_INFO, V380_RTSP_COMPONENT, "timeline_adjusted",
             "camera=%s stream=%s reason=%s by_ms=%lld",
             rs->cams[camera].cfg->name, v380_stream_name(quality),
             adjust_name(tl->adjust), (long long)(tl->adjust_us / 1000));
    tl->adjust = V380_RTP_TL_ADJUST_NONE;
}

void v380_rtsp_publish(v380_rtsp_server *rs, v380_loop *loop, uint32_t camera,
                       v380_stream_kind quality, const uint8_t *au, size_t len,
                       const v380_h264_info *info, bool key_hint,
                       uint64_t capture_ms)
{
    if (!V380_ASSERT(rs != NULL) || !V380_ASSERT(loop != NULL) ||
        !V380_ASSERT(au != NULL) || !V380_ASSERT(info != NULL) ||
        !V380_ASSERT(camera < V380_CONFIG_MAX_CAMERAS) ||
        !V380_ASSERT((quality == V380_STREAM_SD) ||
                     (quality == V380_STREAM_HD))) {
        return;
    }
    v380_rtp_timeline *tl = &rs->timeline[camera][quality];
    uint64_t us = now_us();
    uint32_t ts = v380_rtp_timeline_video(tl, capture_ms, us);
    report_timeline(rs, camera, quality, tl);
    bool key = info->has_idr || key_hint;
    for (uint32_t idx = 0; idx < V380_RTSP_MAX_CLIENTS; idx++) {
        v380_rtsp_client *c = &rs->clients[idx];
        if (!c->active) {
            continue;
        }
        if (c->wait_sdp) {
            /* Parameter sets just arrived: answer the pending DESCRIBE. */
            if ((c->sdp_camera == camera) && (c->sdp_quality == quality) &&
                info->has_sps && info->has_pps) {
                complete_describe(rs, idx, loop);
            }
            continue;
        }
        if (!c->bound || (c->camera != camera) ||
            ((size_t)quality != c->quality) ||
            (c->state != V380_RTSP_CS_PLAYING) ||
            !c->track[V380_RTSP_TRACK_VIDEO].set_up) {
            continue;
        }
        send_au(rs, idx, loop, au, len, info, key, ts, us / 1000u);
    }
}

/* Queues the packets of one audio frame on a client's audio track, or
 * drops the whole frame when the queue cannot hold it. Audio counts as
 * non-keyframe traffic under backpressure (PLAN.md section 10.4). */
static void send_audio(v380_rtsp_server *rs, uint32_t idx, v380_loop *loop,
                       const uint8_t *pcm, size_t packets, uint32_t ts,
                       uint64_t now)
{
    if (!V380_ASSERT((rs != NULL) && (loop != NULL) && (pcm != NULL)) ||
        !V380_ASSERT(idx < V380_RTSP_MAX_CLIENTS) ||
        !V380_ASSERT(packets <= (size_t)V380_RTSP_AUDIO_Q_PACKETS)) {
        return;
    }
    v380_rtsp_client *c = &rs->clients[idx];
    v380_rtsp_track *t = &c->track[V380_RTSP_TRACK_AUDIO];
    uint64_t age = (c->q_bytes > 0u) ? (now - c->queued_since_ms) : 0u;
    v380_rtsp_qdec dec = v380_rtsp_queue_decision(age, false);
    if (dec == V380_RTSP_Q_DROP) {
        t->dropped++;
        rs->stream_stats[c->camera][c->quality].audio_dropped++;
        return;
    }
    if (dec == V380_RTSP_Q_SLOW) {
        rs->stats.slow_clients++;
        v380_log(V380_LOG_WARN, V380_RTSP_COMPONENT, "client_slow",
                 "client=%u peer=%s camera=%s queued_ms=%llu", idx, c->peer_ip,
                 rs->cams[c->camera].cfg->name, (unsigned long long)age);
        client_close(rs, idx, loop, "client_slow");
        return;
    }
    if (packets > ((size_t)V380_RTSP_AUDIO_Q_PACKETS - c->audio_count)) {
        t->dropped++; /* the audio backlog is at its cap */
        rs->stream_stats[c->camera][c->quality].audio_dropped++;
        return;
    }
    uint32_t before = t->seq;
    v380_rtp_stream s = {t->ssrc, t->seq, ts, t->rtp_channel};
    uint32_t last_ts = ts;
    for (size_t i = 0; i < packets; i++) {
        uint8_t frame[V380_RTSP_AUDIO_FRAME_MAX];
        v380_rtp_buf b = {frame, sizeof(frame), 0};
        last_ts = ts + (uint32_t)i * (uint32_t)V380_AUDIO_PACKET_BYTES;
        s.timestamp = last_ts;
        if (!v380_rtp_put_pcma(&b, &s, pcm + (i * (size_t)V380_AUDIO_PACKET_BYTES),
                               (size_t)V380_AUDIO_PACKET_BYTES) ||
            !audio_push(c, frame, b.len)) {
            break;
        }
    }
    uint32_t added = (uint32_t)(s.seq - before);
    t->packets += added;
    rs->stream_stats[c->camera][c->quality].audio_packets += added;
    t->octets += (uint64_t)added * (uint64_t)V380_AUDIO_PACKET_BYTES;
    t->seq = s.seq;
    flush(rs, idx, loop);
}

void v380_rtsp_publish_audio(v380_rtsp_server *rs, v380_loop *loop,
                             uint32_t camera, v380_stream_kind quality,
                             const uint8_t *pcm, size_t packets,
                             uint64_t capture_ms)
{
    if (!V380_ASSERT(rs != NULL) || !V380_ASSERT(loop != NULL) ||
        !V380_ASSERT(pcm != NULL) ||
        !V380_ASSERT(camera < V380_CONFIG_MAX_CAMERAS) ||
        !V380_ASSERT((quality == V380_STREAM_SD) ||
                     (quality == V380_STREAM_HD)) ||
        !V380_ASSERT((packets > 0u) &&
                     (packets <= (size_t)V380_AUDIO_MAX_PACKETS))) {
        return;
    }
    v380_rtp_timeline *tl = &rs->timeline[camera][quality];
    uint64_t us = now_us();
    uint32_t ts = 0u;
    if (!v380_rtp_timeline_audio(tl, capture_ms, us, (uint32_t)packets, &ts)) {
        /* The timeline was pulled down and the frame belongs before audio
         * already sent: it is dropped for every subscriber alike. */
        rs->stream_stats[camera][quality].audio_dropped++;
        return;
    }
    report_timeline(rs, camera, quality, tl);
    for (uint32_t idx = 0; idx < V380_RTSP_MAX_CLIENTS; idx++) {
        v380_rtsp_client *c = &rs->clients[idx];
        if (!c->active || !c->bound || (c->camera != camera) ||
            ((size_t)quality != c->quality) ||
            (c->state != V380_RTSP_CS_PLAYING) ||
            !c->track[V380_RTSP_TRACK_AUDIO].set_up) {
            continue;
        }
        send_audio(rs, idx, loop, pcm, packets, ts, us / 1000u);
    }
}

/* Drops every queued video frame behind an in-flight TCP interleaved frame,
 * keeping only the unsent tail of that one frame so TCP framing stays intact
 * across a camera reconnect. */
static void media_drop_keep_inflight(v380_rtsp_server *rs, v380_rtsp_client *c)
{
    if (!V380_ASSERT((rs != NULL) && (c != NULL))) {
        return;
    }
    if ((c->transport != V380_RTSP_TR_TCP) || (c->q_count == 0u) ||
        (c->q_frame_end <= c->q_first)) {
        media_drop(rs, c);
        return;
    }
    for (uint32_t i = 1u; i < c->q_count; i++) {
        uint32_t slot = (c->q_head + i) % V380_RTSP_QUEUE_CHUNKS;
        pool_give(rs, c->q_chunks[slot]);
        c->q_used_ring[slot] = 0u;
    }
    c->q_count = 1u;
    c->q_used_ring[c->q_head] = (uint32_t)c->q_frame_end;
    c->q_used = c->q_frame_end;
    c->q_bytes = c->q_frame_end - c->q_first;
}

void v380_rtsp_stream_down(v380_rtsp_server *rs, v380_loop *loop,
                           uint32_t camera, v380_stream_kind quality)
{
    if (!V380_ASSERT(rs != NULL) || !V380_ASSERT(loop != NULL) ||
        !V380_ASSERT(camera < V380_CONFIG_MAX_CAMERAS) ||
        !V380_ASSERT((quality == V380_STREAM_SD) ||
                     (quality == V380_STREAM_HD))) {
        return;
    }
    /* The camera session that owned the timeline ended. The next one may
     * bring another capture clock (a reboot, a time sync): start afresh. */
    v380_rtp_timeline_reset(&rs->timeline[camera][quality]);
    for (uint32_t idx = 0; idx < V380_RTSP_MAX_CLIENTS; idx++) {
        v380_rtsp_client *c = &rs->clients[idx];
        if (!c->active || !c->bound || (c->camera != camera) ||
            ((size_t)quality != c->quality)) {
            continue;
        }
        bool tcp = (c->transport == V380_RTSP_TR_TCP);
        /* The queued bytes belong to the session that just ended; the next
         * keyframe of the reconnected stream restarts the video track. */
        c->track[V380_RTSP_TRACK_VIDEO].keyed = false;
        media_drop_keep_inflight(rs, c);
        audio_drop_keep_inflight(c);
        bool want = (c->ctrl_len > 0u) ||
                    (tcp && ((c->q_bytes > 0u) || (c->audio_count > 0u)));
        if ((c->want_out != want) && (c->watch >= 0)) {
            if (v380_loop_watch_set(loop, c->watch,
                                    want ? (V380_LO_IN | V380_LO_OUT)
                                         : V380_LO_IN) == 0) {
                c->want_out = want;
            }
        }
    }
}

/* --- UDP transport ---------------------------------------------------------
 */

/* Picks the local address for a UDP socket of the client's address family:
 * the configured bind address when the families match, or 0.0.0.0 when a
 * dual-stack "::" listener serves an IPv4-mapped client. */
static bool udp_bind_addr(const v380_ip_addr *bind_addr,
                          const v380_ip_addr *peer_addr, v380_ip_addr *out)
{
    if (!V380_ASSERT(bind_addr != NULL) || !V380_ASSERT(peer_addr != NULL) ||
        !V380_ASSERT(out != NULL)) {
        return false;
    }
    if (bind_addr->family == peer_addr->family) {
        *out = *bind_addr;
        return true;
    }
    if ((bind_addr->family == (uint8_t)AF_INET6) &&
        (peer_addr->family == (uint8_t)AF_INET) &&
        v380_net_ip_is_any(bind_addr)) {
        v380_net_ipv4(0u, out);
        return true;
    }
    return false;
}

/* One nonblocking UDP socket bound to local:port (port 0 lets the kernel
 * choose); *bound receives the actual port. */
static bool bind_dgram(const v380_ip_addr *local, uint16_t port, int *fd,
                       uint16_t *bound)
{
    if (!V380_ASSERT(local != NULL) || !V380_ASSERT(fd != NULL) ||
        !V380_ASSERT(bound != NULL)) {
        return false;
    }
    int family = (int)local->family;
    if ((family != AF_INET) && (family != AF_INET6)) {
        return false;
    }
    int s = socket(family, SOCK_DGRAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
    if (s < 0) {
        return false;
    }
    if (family == AF_INET6) {
        const int one = 1;
        if (setsockopt(s, IPPROTO_IPV6, IPV6_V6ONLY, &one, sizeof(one)) != 0) {
            (void)v380_net_close(s);
            return false;
        }
    }
    struct sockaddr_storage sa;
    socklen_t slen = v380_net_to_sockaddr(local, port, &sa);
    struct sockaddr_storage actual;
    socklen_t alen = sizeof(actual);
    if ((slen == 0u) || (bind(s, (const struct sockaddr *)&sa, slen) != 0) ||
        (getsockname(s, (struct sockaddr *)&actual, &alen) != 0)) {
        /* A failed setup has no recovery path for the descriptor. */
        (void)v380_net_close(s);
        return false;
    }
    *fd = s;
    *bound = v380_net_sockaddr_port((const struct sockaddr *)&actual);
    return true;
}

/* Binds the RTP/RTCP socket pair of a UDP transport: RTP on an even port
 * and RTCP on the next one (RFC 3550 section 11). The kernel does not
 * guarantee parity for ephemeral ports, so the attempt is bounded. */
static bool open_udp_pair(const v380_ip_addr *bind_addr,
                          const v380_ip_addr *peer_addr, int *rtp_fd,
                          int *rtcp_fd, uint16_t *port)
{
    if (!V380_ASSERT(bind_addr != NULL) || !V380_ASSERT(peer_addr != NULL) ||
        !V380_ASSERT(rtp_fd != NULL) || !V380_ASSERT(rtcp_fd != NULL) ||
        !V380_ASSERT(port != NULL)) {
        return false;
    }
    v380_ip_addr local;
    if (!udp_bind_addr(bind_addr, peer_addr, &local)) {
        return false;
    }
    for (int attempt = 0; attempt < V380_RTSP_UDP_BIND_ATTEMPTS; attempt++) {
        int a = -1;
        uint16_t pa = 0;
        if (!bind_dgram(&local, 0, &a, &pa) || (pa == 0u) ||
            ((pa & 1u) != 0u)) {
            close_logged(a, "-");
            continue;
        }
        int b = -1;
        uint16_t pb = 0;
        if (!bind_dgram(&local, (uint16_t)(pa + 1u), &b, &pb) ||
            (pb != (uint16_t)(pa + 1u))) {
            close_logged(a, "-");
            close_logged(b, "-");
            continue;
        }
        *rtp_fd = a;
        *rtcp_fd = b;
        *port = pa;
        return true;
    }
    return false;
}

void v380_rtsp_on_rtcp(v380_rtsp_server *rs, uint32_t id)
{
    if (!V380_ASSERT(rs != NULL) || !V380_ASSERT(id < V380_RTSP_MAX_CLIENTS)) {
        return;
    }
    v380_rtsp_client *c = &rs->clients[id];
    if (!V380_ASSERT(c->active)) {
        return;
    }
    uint8_t buf[2048];
    /* Every set-up track has an RTCP socket of its own. */
    for (size_t track = 0; track < (size_t)V380_RTSP_TRACKS; track++) {
        int fd = c->track[track].rtcp_fd;
        if (fd < 0) {
            continue;
        }
        for (int i = 0; i < V380_RTSP_MAX_UDP_RX_PER_WAKE; i++) {
            struct sockaddr_storage from;
            socklen_t flen = sizeof(from);
            ssize_t n = recvfrom(fd, buf, sizeof(buf), 0,
                                 (struct sockaddr *)&from, &flen);
            if (n <= 0) {
                /* EAGAIN, an error, or an empty datagram: none is fatal. */
                break;
            }
            v380_ip_addr from_ip;
            if (!v380_net_from_sockaddr((const struct sockaddr *)&from, flen,
                                        &from_ip) ||
                !v380_net_ip_equal(&from_ip, &c->peer_addr)) {
                continue; /* not the control peer: ignore, do not refresh */
            }
            c->rtcp_rx++;
            c->last_activity_ms = now_ms(); /* receiver reports keep the session */
        }
    }
}

/* --- request helpers -------------------------------------------------------
 */

/* True when the request names a session other than this connection's. A
 * request without a Session header uses the connection's own session. */
static bool session_mismatch(const v380_rtsp_client *c,
                             const v380_rtsp_request *req)
{
    if (!V380_ASSERT((c != NULL) && (req != NULL)) ||
        !V380_ASSERT((req->session.n == 0u) || (req->session.s != NULL))) {
        return true; /* without a verifiable session, never accept one */
    }
    if (req->session.n == 0u) {
        return false;
    }
    return !c->bound || (strlen(c->session) != req->session.n) ||
           (memcmp(c->session, req->session.s, req->session.n) != 0);
}

/* Request-rate guard (PLAN.md section 11.5): V380_RTSP_RATE_LIMIT
 * requests per client inside one window. */
static bool over_rate_limit(v380_rtsp_client *c)
{
    if (!V380_ASSERT(c != NULL)) {
        return true; /* an unknown client is not served */
    }
    uint64_t now = now_ms();
    if ((now - c->rate_window_ms) >= V380_RTSP_RATE_WINDOW_MS) {
        c->rate_window_ms = now;
        c->rate_count = 0;
    }
    return ++c->rate_count > V380_RTSP_RATE_LIMIT;
}

/* Copies the plain authority of the request URL into host; empty when the
 * URL has none worth echoing. */
static void request_host(const v380_rtsp_request *req, char *host, size_t cap)
{
    v380_rtsp_url url;
    if (!V380_ASSERT((req != NULL) && (host != NULL) && (cap > 0u))) {
        return;
    }
    host[0] = '\0';
    /* An empty authority comes back as a null pointer: never copy it. */
    if (v380_rtsp_parse_url(req->url, &url) && (url.authority.n > 0u) &&
        V380_ASSERT(url.authority.n < cap)) {
        (void)memcpy(host, url.authority.s, url.authority.n);
        host[url.authority.n] = '\0';
    }
}

/* What a request target names: a configured camera stream and, when the
 * URL carries a track, the media track it selects. */
typedef struct {
    uint32_t camera; /* index into the server's camera table */
    v380_stream_kind quality;
    size_t track; /* V380_RTSP_TRACK_VIDEO or V380_RTSP_TRACK_AUDIO */
} v380_rtsp_target;

/* Resolves "/cam/<name>/<quality>[/trackID=<n>]": the video track when the
 * URL names none or trackID=0, the audio track for trackID=1, and false for
 * anything else. The audio track exists only while the stream offers
 * audio: audio = on and a media login that succeeded. */
static bool find_target(const v380_rtsp_server *rs, v380_rtsp_span url,
                        v380_rtsp_target *out)
{
    v380_rtsp_url u;
    if (!V380_ASSERT((rs != NULL) && (out != NULL)) ||
        !v380_rtsp_parse_url(url, &u) || (u.quality < 0) ||
        (u.has_track && (u.track >= (uint32_t)V380_RTSP_TRACKS))) {
        return false;
    }
    for (size_t i = 0; i < rs->cam_count; i++) {
        const v380_camera *cam = &rs->cams[i];
        if ((cam->cfg == NULL) || (strlen(cam->cfg->name) != u.name.n) ||
            (memcmp(cam->cfg->name, u.name.s, u.name.n) != 0)) {
            continue;
        }
        const v380_camera_stream *st = &cam->streams[u.quality];
        out->camera = (uint32_t)i;
        out->quality = (v380_stream_kind)u.quality;
        out->track = (u.has_track && (u.track == 1u))
                         ? (size_t)V380_RTSP_TRACK_AUDIO
                         : (size_t)V380_RTSP_TRACK_VIDEO;
        /* The camera exists: its stream must be configured, and the audio
         * track must be offered. */
        return st->configured &&
               ((out->track == (size_t)V380_RTSP_TRACK_VIDEO) ||
                st->audio_enabled);
    }
    return false;
}

/* The authority of the URLs handed back to the client: the one it used
 * in its request when that was plain, else the server side of the
 * connection. */
static bool authority_of(char *out, size_t cap, const v380_rtsp_server *rs,
                         const v380_rtsp_client *c, const char *host)
{
    if (!V380_ASSERT((out != NULL) && (rs != NULL) && (c != NULL) &&
                     (host != NULL))) {
        return false;
    }
    int n = 0;
    if (host[0] != '\0') {
        n = snprintf(out, cap, "%s", host);
    } else if (c->local_v6) {
        n = snprintf(out, cap, "[%s]:%u", c->local_ip, (unsigned)rs->port);
    } else {
        n = snprintf(out, cap, "%s:%u", c->local_ip, (unsigned)rs->port);
    }
    if (!V380_ASSERT((n >= 0) && ((size_t)n < cap))) {
        return false;
    }
    return true;
}

/* "rtsp://<authority>/cam/<camera>/<quality>/". */
static bool stream_base(const v380_rtsp_server *rs, uint32_t camera,
                        v380_stream_kind quality, const char *auth, char *out,
                        size_t *out_len)
{
    const v380_camera *cam = &rs->cams[camera];
    if (!V380_ASSERT(rs != NULL) ||
        !V380_ASSERT((auth != NULL) && (auth[0] != '\0')) ||
        !V380_ASSERT((out != NULL) && (out_len != NULL)) ||
        !V380_ASSERT(cam->cfg != NULL)) {
        return false;
    }
    int n = snprintf(out, V380_RTSP_URL_MAX, "rtsp://%s/cam/%s/%s/", auth,
                     cam->cfg->name, v380_stream_name(quality));
    if (!V380_ASSERT((n >= 0) && ((size_t)n < V380_RTSP_URL_MAX))) {
        return false;
    }
    *out_len = (size_t)n;
    return true;
}

/* --- method handlers -------------------------------------------------------
 */

/* A response without body and one extra header line. */
static void respond_header(v380_rtsp_server *rs, uint32_t idx, v380_loop *loop,
                           const v380_rtsp_request *req, unsigned code,
                           const char *reason, const char *name,
                           const char *value)
{
    if (!V380_ASSERT((rs != NULL) && (loop != NULL) && (req != NULL) &&
                     (name != NULL) && (value != NULL)) ||
        !V380_ASSERT(idx < V380_RTSP_MAX_CLIENTS)) {
        return;
    }
    v380_rtsp_msg m;
    m.len = 0u;
    if (!msg_start(&m, code, reason, req) ||
        !msg_printf(&m, "%s: %s\r\n", name, value) || !msg_end(&m, 0u)) {
        client_close(rs, idx, loop, "response_failed");
        return;
    }
    msg_send(rs, idx, loop, &m, NULL, 0u);
}

/* DESCRIBE answer: the session description of c->sdp_camera/quality. */
static void respond_describe(v380_rtsp_server *rs, uint32_t id, v380_loop *loop,
                             const v380_rtsp_request *req)
{
    if (!V380_ASSERT((rs != NULL) && (loop != NULL) && (req != NULL)) ||
        !V380_ASSERT(id < V380_RTSP_MAX_CLIENTS)) {
        return;
    }
    v380_rtsp_client *c = &rs->clients[id];
    if (!V380_ASSERT(c->sdp_camera < rs->cam_count)) {
        return; /* no stream was ever selected for this DESCRIBE */
    }
    const v380_camera *cam = &rs->cams[c->sdp_camera];
    const v380_h264_cache *h264 = &cam->streams[c->sdp_quality].h264;
    char sdp[V380_SDP_MAX];
    size_t sdp_len = 0;
    v380_rtsp_msg m;
    m.len = 0u;
    v380_sdp_input in;
    (void)memset(&in, 0, sizeof(in));
    in.name = cam->cfg->name;
    in.quality = c->sdp_quality;
    in.address = c->local_ip;
    in.ipv6 = c->local_v6;
    in.h264 = h264;
    /* The audio track is offered while the stream has audio (PLAN.md 11.3);
     * a DESCRIBE never waits for an audio frame to prove it. */
    in.audio = cam->streams[c->sdp_quality].audio_enabled;
    bool ok = v380_sdp_build(&in, sdp, sizeof(sdp), &sdp_len) &&
              msg_start(&m, 200, "OK", req) &&
              msg_printf(&m, "Content-Base: %s\r\n", c->sdp_base) &&
              msg_printf(&m, "Content-Type: application/sdp\r\n") &&
              msg_end(&m, sdp_len);
    if (!ok) {
        respond_simple(rs, id, loop, req, 500, "Internal Server Error");
        return;
    }
    v380_log(V380_LOG_INFO, V380_RTSP_COMPONENT, "describe",
             "client=%u peer=%s camera=%s stream=%s sprop=%d audio=%d", id,
             c->peer_ip, cam->cfg->name, v380_stream_name(c->sdp_quality),
             h264->valid ? 1 : 0, in.audio ? 1 : 0);
    msg_send(rs, id, loop, &m, (const uint8_t *)sdp, sdp_len);
}

/* Answers the DESCRIBE that waited for SPS/PPS, with them when they
 * arrived in time. */
static void complete_describe(v380_rtsp_server *rs, uint32_t id,
                              v380_loop *loop)
{
    if (!V380_ASSERT((rs != NULL) && (loop != NULL)) ||
        !V380_ASSERT(id < V380_RTSP_MAX_CLIENTS)) {
        return;
    }
    v380_rtsp_client *c = &rs->clients[id];
    if (!V380_ASSERT(c->active && c->wait_sdp)) {
        return; /* nothing is pending on this connection */
    }
    uint32_t sdp_cam = c->sdp_camera;
    v380_stream_kind sdp_qi = c->sdp_quality;
    v380_rtsp_request req;
    (void)memset(&req, 0, sizeof(req));
    req.method = V380_RTSP_M_DESCRIBE;
    req.has_cseq = c->sdp_has_cseq;
    req.cseq = c->sdp_cseq;
    c->wait_sdp = false;
    respond_describe(rs, id, loop, &req);
    notify_demand(rs, sdp_cam, sdp_qi);
}

static void handle_describe(v380_rtsp_server *rs, uint32_t id, v380_loop *loop,
                            const v380_rtsp_request *req)
{
    if (!V380_ASSERT((rs != NULL) && (loop != NULL) && (req != NULL)) ||
        !V380_ASSERT(id < V380_RTSP_MAX_CLIENTS)) {
        return;
    }
    v380_rtsp_client *c = &rs->clients[id];
    /* A pending DESCRIBE is answered before this request overwrites the
     * base, camera, and CSeq its answer needs: RFC 2326 clients may
     * pipeline requests, and a leftover wait would reject their SETUP. */
    if (c->wait_sdp) {
        complete_describe(rs, id, loop);
        if (!rs->clients[id].active) {
            return;
        }
        c = &rs->clients[id];
    }
    v380_rtsp_target target;
    char host[V380_RTSP_AUTHORITY_MAX + 1];
    char auth[V380_RTSP_AUTHORITY_MAX + 1];
    size_t base_len = 0;
    request_host(req, host, sizeof(host));
    /* The description covers the whole stream, whichever of its tracks the
     * URL names; a track the stream does not have is not found. */
    if (!find_target(rs, req->url, &target)) {
        respond_simple(rs, id, loop, req, 404, "Not Found");
        return;
    }
    if (!authority_of(auth, sizeof(auth), rs, c, host) ||
        !stream_base(rs, target.camera, target.quality, auth, c->sdp_base,
                     &base_len)) {
        respond_simple(rs, id, loop, req, 500, "Internal Server Error");
        return;
    }
    /* Remember the request: its answer may be deferred. */
    c->sdp_camera = target.camera;
    c->sdp_quality = target.quality;
    c->sdp_has_cseq = req->has_cseq;
    c->sdp_cseq = req->cseq;
    if (rs->cams[target.camera].streams[target.quality].h264.valid) {
        /* Warm up an idle on_demand stream while the client sends SETUP. */
        v380_service_stream_touch(target.camera, target.quality);
        respond_describe(rs, id, loop, req);
        return;
    }
    /* Wait up to 2 s for the parameter sets (PLAN.md section 11.3). */
    c->wait_sdp = true;
    c->sdp_deadline_ms = now_ms() + V380_RTSP_SDP_WAIT_MS;
    notify_demand(rs, target.camera, target.quality);
    client_schedule(rs, id, loop);
}

/* New session identity: a random 16-character id. */
static bool create_session(v380_rtsp_client *c)
{
    if (!V380_ASSERT(c != NULL)) {
        return false;
    }
    if (v380_crypto_rand_alnum(c->session, V380_RTSP_SESSION_ID_LEN) !=
        V380_CRYPTO_OK) {
        return false;
    }
    /* The id is written without its terminator; the slot was zeroed. */
    return V380_ASSERT(c->session[V380_RTSP_SESSION_ID_LEN] == '\0');
}

/* New RTP identity of a track: a random SSRC and a random first sequence
 * number, drawn at SETUP so that the answer can name the SSRC. */
static bool create_track(v380_rtsp_track *t)
{
    uint8_t rnd[6];
    if (!V380_ASSERT(t != NULL)) {
        return false;
    }
    if (v380_crypto_rand_bytes(rnd, sizeof(rnd)) != V380_CRYPTO_OK) {
        return false;
    }
    t->ssrc = ((uint32_t)rnd[0] << 24u) | ((uint32_t)rnd[1] << 16u) |
              ((uint32_t)rnd[2] << 8u) | (uint32_t)rnd[3];
    t->seq = ((uint32_t)rnd[4] << 8u) | (uint32_t)rnd[5];
    return true;
}

/* Binds, watches, and aims the UDP socket pair of one track at the client's
 * ports. The channel tag of a queued frame selects its socket: UDP has no
 * channels on the wire, so two distinct values are all it takes. */
static bool open_udp(v380_rtsp_server *rs, uint32_t idx, v380_loop *loop,
                     const v380_rtsp_transport_req *tr, v380_rtsp_track *t)
{
    if (!V380_ASSERT((rs != NULL) && (loop != NULL) && (tr != NULL) &&
                     (t != NULL)) ||
        !V380_ASSERT(idx < V380_RTSP_MAX_CLIENTS)) {
        return false;
    }
    v380_rtsp_client *c = &rs->clients[idx];
    struct sockaddr_storage peer;
    struct sockaddr_storage rtcp_peer;
    if ((v380_net_to_sockaddr(&c->peer_addr, tr->client_rtp_port, &peer) ==
         0u) ||
        (v380_net_to_sockaddr(&c->peer_addr, tr->client_rtcp_port,
                              &rtcp_peer) == 0u)) {
        return false;
    }
    int rtp = -1;
    int rtcp = -1;
    uint16_t port = 0;
    if (!open_udp_pair(&rs->bind_addr, &c->peer_addr, &rtp, &rtcp, &port)) {
        return false;
    }
    t->rtp_fd = rtp;
    t->rtcp_fd = rtcp;
    t->server_port = port;
    t->peer = peer; /* the control peer supplies the address */
    t->rtcp_peer = rtcp_peer;
    /* The channel tag of a queued frame selects its socket. UDP has no
     * channels on the wire, so two distinct values are all it takes. */
    t->rtp_channel = 0u;
    t->rtcp_channel = 1u;
    t->rtcp_watch =
        v380_loop_watch(loop, rtcp, V380_LK_RTSP_RTCP, idx, V380_LO_IN);
    if (t->rtcp_watch < 0) {
        t->rtcp_watch = -1;
        /* Descriptors without a watcher have no recovery path. */
        close_logged(rtp, c->peer_ip);
        close_logged(rtcp, c->peer_ip);
        t->rtp_fd = -1;
        t->rtcp_fd = -1;
        return false;
    }
    return true;
}

/* True when no other track of the session uses either interleaved channel:
 * on a TCP connection the channel is what tells the tracks apart. */
static bool channels_free(const v380_rtsp_client *c,
                          const v380_rtsp_track *t, uint8_t rtp,
                          uint8_t rtcp)
{
    if (!V380_ASSERT((c != NULL) && (t != NULL))) {
        return false;
    }
    for (size_t track = 0; track < (size_t)V380_RTSP_TRACKS; track++) {
        const v380_rtsp_track *other = &c->track[track];
        if ((other == t) || !other->set_up ||
            (c->transport != V380_RTSP_TR_TCP)) {
            continue;
        }
        bool rtp_used =
            (rtp <= other->rtp_channel) && (other->rtp_channel <= rtcp);
        bool rtcp_used =
            (rtp <= other->rtcp_channel) && (other->rtcp_channel <= rtcp);
        if (rtp_used || rtcp_used) {
            return false;
        }
    }
    return true;
}

/* Applies the requested transport to one track of a session that is not
 * playing yet; an impossible request is answered here and reports false. */
static bool setup_transport(v380_rtsp_server *rs, uint32_t id, v380_loop *loop,
                            const v380_rtsp_request *req, v380_rtsp_track *t)
{
    if (!V380_ASSERT((rs != NULL) && (loop != NULL) && (req != NULL) &&
                     (t != NULL)) ||
        !V380_ASSERT(id < V380_RTSP_MAX_CLIENTS)) {
        return false;
    }
    v380_rtsp_client *c = &rs->clients[id];
    const v380_rtsp_transport_req *tr = &req->transport;
    if (tr->kind == V380_RTSP_TR_NONE) {
        respond_simple(rs, id, loop, req, 461, "Unsupported Transport");
        return false;
    }
    /* The session keeps the transport of its first SETUP. */
    if ((c->transport != V380_RTSP_TR_NONE) &&
        (tr->kind != c->transport)) {
        respond_simple(rs, id, loop, req, 461, "Unsupported Transport");
        return false;
    }
    close_track_udp(c, t, loop);
    if (tr->kind == V380_RTSP_TR_TCP) {
        if (!channels_free(c, t, tr->rtp_channel, tr->rtcp_channel)) {
            respond_simple(rs, id, loop, req, 461, "Unsupported Transport");
            return false;
        }
        c->transport = V380_RTSP_TR_TCP;
        t->rtp_channel = tr->rtp_channel;
        t->rtcp_channel = tr->rtcp_channel;
        return true;
    }
    if (!open_udp(rs, id, loop, tr, t)) {
        t->set_up = false; /* close_track_udp released any previous pair */
        v380_log(V380_LOG_WARN, V380_RTSP_COMPONENT, "udp_setup_failed",
                 "client=%u peer=%s", id, c->peer_ip);
        respond_simple(rs, id, loop, req, 500, "Internal Server Error");
        return false;
    }
    c->transport = V380_RTSP_TR_UDP;
    return true;
}

static const char *transport_name(const v380_rtsp_client *c)
{
    if (!V380_ASSERT(c != NULL)) {
        return "?";
    }
    return (c->transport == V380_RTSP_TR_TCP) ? "tcp" : "udp";
}

static const char *track_name(size_t track)
{
    if (!V380_ASSERT(track < (size_t)V380_RTSP_TRACKS)) {
        return "?";
    }
    return (track == (size_t)V380_RTSP_TRACK_AUDIO) ? "audio" : "video";
}

static void respond_setup(v380_rtsp_server *rs, uint32_t id, v380_loop *loop,
                          const v380_rtsp_request *req,
                          const v380_rtsp_track *t)
{
    if (!V380_ASSERT((rs != NULL) && (loop != NULL) && (req != NULL) &&
                     (t != NULL)) ||
        !V380_ASSERT(id < V380_RTSP_MAX_CLIENTS)) {
        return;
    }
    v380_rtsp_client *c = &rs->clients[id];
    v380_rtsp_msg m;
    m.len = 0u;
    bool ok = msg_start(&m, 200, "OK", req) && msg_session(&m, c);
    if (c->transport == V380_RTSP_TR_TCP) {
        ok = ok && msg_printf(&m,
                              "Transport: RTP/AVP/TCP;unicast;interleaved="
                              "%u-%u;ssrc=%08X\r\n",
                              (unsigned)t->rtp_channel,
                              (unsigned)t->rtcp_channel, (unsigned)t->ssrc);
    } else {
        ok = ok && msg_printf(&m,
                              "Transport: RTP/AVP;unicast;client_port="
                              "%u-%u;server_port=%u-%u;ssrc=%08X\r\n",
                              (unsigned)v380_net_sockaddr_port(
                                  (const struct sockaddr *)&t->peer),
                              (unsigned)v380_net_sockaddr_port(
                                  (const struct sockaddr *)&t->rtcp_peer),
                              (unsigned)t->server_port,
                              (unsigned)t->server_port + 1u, (unsigned)t->ssrc);
    }
    if (!ok || !msg_end(&m, 0u)) {
        client_close(rs, id, loop, "response_failed");
        return;
    }
    msg_send(rs, id, loop, &m, NULL, 0u);
}

static void handle_setup(v380_rtsp_server *rs, uint32_t id, v380_loop *loop,
                         const v380_rtsp_request *req)
{
    if (!V380_ASSERT((rs != NULL) && (loop != NULL) && (req != NULL)) ||
        !V380_ASSERT(id < V380_RTSP_MAX_CLIENTS)) {
        return;
    }
    v380_rtsp_client *c = &rs->clients[id];
    v380_rtsp_target target;
    if (!find_target(rs, req->url, &target)) {
        respond_simple(rs, id, loop, req, 404, "Not Found");
        return;
    }
    if (session_mismatch(c, req)) {
        respond_simple(rs, id, loop, req, 454, "Session Not Found");
        return;
    }
    /* One session serves one camera stream: every later SETUP names another
     * track of that stream or nothing. */
    if (c->bound && ((c->camera != target.camera) ||
                     ((size_t)target.quality != c->quality))) {
        respond_simple(rs, id, loop, req, 454, "Session Not Found");
        return;
    }
    v380_rtsp_track *t = &c->track[target.track];
    if (c->state == V380_RTSP_CS_PLAYING) {
        /* The transport is fixed while a stream plays. */
        if (t->set_up) {
            respond_setup(rs, id, loop, req, t);
        } else {
            respond_simple(rs, id, loop, req, 455,
                           "Method Not Valid in This State");
        }
        return;
    }
    if (!setup_transport(rs, id, loop, req, t)) {
        return;
    }
    bool ok = t->set_up || create_track(t);
    ok = ok && (c->bound || create_session(c));
    if (!ok) {
        close_track_udp(c, t, loop);
        respond_simple(rs, id, loop, req, 500, "Internal Server Error");
        return;
    }
    c->bound = true;
    c->camera = target.camera;
    c->quality = (size_t)target.quality;
    t->set_up = true;
    c->state = V380_RTSP_CS_READY;
    notify_demand(rs, target.camera, target.quality);
    v380_log(V380_LOG_INFO, V380_RTSP_COMPONENT, "setup",
             "client=%u peer=%s camera=%s stream=%s track=%s transport=%s",
             id, c->peer_ip, rs->cams[target.camera].cfg->name,
             v380_stream_name(target.quality), track_name(target.track),
             transport_name(c));
    respond_setup(rs, id, loop, req, t);
}

/* PLAY answer. One RTP-Info entry per set-up track (RFC 2326 section
 * 12.33): the client's next sequence number and the RTP timestamp of the
 * latest media published for the stream. */
static void respond_play(v380_rtsp_server *rs, uint32_t id, v380_loop *loop,
                         const v380_rtsp_request *req)
{
    if (!V380_ASSERT((rs != NULL) && (loop != NULL) && (req != NULL)) ||
        !V380_ASSERT(id < V380_RTSP_MAX_CLIENTS)) {
        return;
    }
    v380_rtsp_client *c = &rs->clients[id];
    if (!V380_ASSERT(c->bound && (c->camera < rs->cam_count))) {
        return; /* the URL names a stream that was never set up */
    }
    char host[V380_RTSP_AUTHORITY_MAX + 1];
    char auth[V380_RTSP_AUTHORITY_MAX + 1];
    char base[V380_RTSP_URL_MAX];
    size_t base_len = 0;
    v380_rtsp_msg m;
    m.len = 0u;
    bool first = true;
    request_host(req, host, sizeof(host));
    bool ok = authority_of(auth, sizeof(auth), rs, c, host) &&
              stream_base(rs, c->camera, (v380_stream_kind)c->quality, auth,
                          base, &base_len) &&
              msg_start(&m, 200, "OK", req) && msg_session(&m, c) &&
              msg_printf(&m, "RTP-Info: ");
    for (size_t track = 0; ok && (track < (size_t)V380_RTSP_TRACKS);
         track++) {
        const v380_rtsp_track *t = &c->track[track];
        if (!t->set_up) {
            continue;
        }
        /* An audio timestamp is where the latest frame ended, which is the
         * time of the next audio packet. Before the first unit of a track
         * the stream names no time. */
        const v380_rtp_timeline *tl = &rs->timeline[c->camera][c->quality];
        uint32_t rtptime = (track == (size_t)V380_RTSP_TRACK_AUDIO)
                               ? (tl->audio_valid ? tl->audio_next : 0u)
                               : (tl->video_valid ? tl->video_last : 0u);
        ok = msg_printf(&m, "%surl=%strackID=%u;seq=%u;rtptime=%u",
                        first ? "" : ",", base, (unsigned)track,
                        (unsigned)v380_rtp_seq16(t->seq), rtptime);
        first = false;
    }
    ok = ok && msg_printf(&m, "\r\n") &&
         msg_printf(&m, "Range: npt=now-\r\n") && msg_end(&m, 0u);
    if (!ok) {
        client_close(rs, id, loop, "response_failed");
        return;
    }
    msg_send(rs, id, loop, &m, NULL, 0u);
}

static void handle_play(v380_rtsp_server *rs, uint32_t id, v380_loop *loop,
                        const v380_rtsp_request *req)
{
    if (!V380_ASSERT((rs != NULL) && (loop != NULL) && (req != NULL)) ||
        !V380_ASSERT(id < V380_RTSP_MAX_CLIENTS)) {
        return;
    }
    v380_rtsp_client *c = &rs->clients[id];
    if (session_mismatch(c, req)) {
        respond_simple(rs, id, loop, req, 454, "Session Not Found");
        return;
    }
    if ((c->state != V380_RTSP_CS_READY) &&
        (c->state != V380_RTSP_CS_PLAYING)) {
        respond_simple(rs, id, loop, req, 455,
                       "Method Not Valid in This State");
        return;
    }
    if (c->state == V380_RTSP_CS_READY) {
        c->state = V380_RTSP_CS_PLAYING;
        c->setup_deadline_ms = 0u;
        for (size_t track = 0; track < (size_t)V380_RTSP_TRACKS; track++) {
            v380_rtsp_track *t = &c->track[track];
            t->keyed = false; /* video: the first unit must be a keyframe */
            t->packets = 0u;
            t->octets = 0u;
        }
        /* Sender reports for every set-up track are due five seconds from
         * now. Scheduling may close a client whose timer cannot be armed. */
        c->sr_due_ms = now_ms() + V380_RTSP_SR_INTERVAL_MS;
        v380_log(V380_LOG_INFO, V380_RTSP_COMPONENT, "play",
                 "client=%u peer=%s camera=%s stream=%s transport=%s "
                 "audio=%d",
                 id, c->peer_ip, rs->cams[c->camera].cfg->name,
                 v380_stream_name((v380_stream_kind)c->quality),
                 transport_name(c),
                 c->track[V380_RTSP_TRACK_AUDIO].set_up ? 1 : 0);
        client_schedule(rs, id, loop);
        if (!rs->clients[id].active) {
            return;
        }
    }
    respond_play(rs, id, loop, req);
}

static void handle_teardown(v380_rtsp_server *rs, uint32_t id, v380_loop *loop,
                            const v380_rtsp_request *req)
{
    if (!V380_ASSERT((rs != NULL) && (loop != NULL) && (req != NULL)) ||
        !V380_ASSERT(id < V380_RTSP_MAX_CLIENTS)) {
        return;
    }
    v380_rtsp_client *c = &rs->clients[id];
    v380_rtsp_msg m;
    if (session_mismatch(c, req)) {
        respond_simple(rs, id, loop, req, 454, "Session Not Found");
        return;
    }
    v380_log(
        (c->state == V380_RTSP_CS_PLAYING) ? V380_LOG_INFO : V380_LOG_DEBUG,
        V380_RTSP_COMPONENT, "teardown", "client=%u peer=%s", id, c->peer_ip);
    /* The client is leaving: queued media is of no use to it, and the
     * answer must not wait behind it on a backed-up connection. A partly
     * written TCP interleaved frame still finishes first so the answer
     * lands on a frame boundary. */
    media_drop_keep_inflight(rs, c);
    audio_drop_keep_inflight(c);
    /* The answer is best effort. A client that closed right after sending
     * TEARDOWN (VLC stopped by a run-time limit does) is already gone;
     * the write results have no recovery because the session ends next. */
    if (msg_simple(&m, 200, "OK", c, req) &&
        ctrl_append(c, (const uint8_t *)m.buf, m.len)) {
        if (c->transport == V380_RTSP_TR_TCP) {
            (void)flush_tcp(rs, c);
        } else {
            (void)ctrl_flush(c);
        }
    }
    client_close(rs, id, loop, "teardown");
}

/* Requests served while a DESCRIBE answer is still pending: they do not
 * invalidate that answer. */
static bool keeps_pending_describe(v380_rtsp_method method)
{
    return (method == V380_RTSP_M_OPTIONS) ||
           (method == V380_RTSP_M_GET_PARAMETER) ||
           (method == V380_RTSP_M_SET_PARAMETER) ||
           (method == V380_RTSP_M_TEARDOWN) || (method == V380_RTSP_M_DESCRIBE);
}

static void dispatch_method(v380_rtsp_server *rs, uint32_t id, v380_loop *loop,
                            const v380_rtsp_request *req)
{
    if (!V380_ASSERT((rs != NULL) && (loop != NULL) && (req != NULL)) ||
        !V380_ASSERT(id < V380_RTSP_MAX_CLIENTS)) {
        return;
    }
    switch (req->method) {
    case V380_RTSP_M_OPTIONS:
        respond_header(rs, id, loop, req, 200, "OK", "Public",
                       V380_RTSP_PUBLIC);
        break;
    case V380_RTSP_M_DESCRIBE:
        handle_describe(rs, id, loop, req);
        break;
    case V380_RTSP_M_SETUP:
        handle_setup(rs, id, loop, req);
        break;
    case V380_RTSP_M_PLAY:
        handle_play(rs, id, loop, req);
        break;
    case V380_RTSP_M_TEARDOWN:
        handle_teardown(rs, id, loop, req);
        break;
    case V380_RTSP_M_GET_PARAMETER:
    case V380_RTSP_M_SET_PARAMETER:
        respond_simple(rs, id, loop, req, 200, "OK"); /* keepalive */
        break;
    case V380_RTSP_M_UNSUPPORTED:
        respond_header(rs, id, loop, req, 405, "Method Not Allowed", "Allow",
                       V380_RTSP_PUBLIC);
        break;
    default:
        /* The method enum is closed; this is unreachable. */
        if (!V380_ASSERT(false)) {
            client_close(rs, id, loop, "state_error");
        }
        break;
    }
}

static const char *rtsp_method_name(v380_rtsp_method method)
{
    switch (method) {
    case V380_RTSP_M_OPTIONS:
        return "OPTIONS";
    case V380_RTSP_M_DESCRIBE:
        return "DESCRIBE";
    case V380_RTSP_M_SETUP:
        return "SETUP";
    case V380_RTSP_M_PLAY:
        return "PLAY";
    case V380_RTSP_M_TEARDOWN:
        return "TEARDOWN";
    case V380_RTSP_M_GET_PARAMETER:
        return "GET_PARAMETER";
    case V380_RTSP_M_SET_PARAMETER:
        return "SET_PARAMETER";
    default:
        return "UNSUPPORTED";
    }
}

static bool rtsp_request_authorized(const v380_rtsp_server *rs,
                                    const v380_rtsp_client *c,
                                    const v380_rtsp_request *req)
{
    if (!V380_ASSERT(rs != NULL) || !V380_ASSERT(c != NULL) ||
        !V380_ASSERT(req != NULL)) {
        return false;
    }
    if (!rs->auth.enabled) {
        return true;
    }
    if (!req->has_authorization || (req->url.n > V380_DIGEST_URI_MAX) ||
        !V380_ASSERT((req->url.s != NULL) || (req->url.n == 0u))) {
        return false;
    }
    char uri[V380_DIGEST_URI_MAX + 1u];
    if (req->url.n > 0u) {
        (void)memcpy(uri, req->url.s, req->url.n);
    }
    uri[req->url.n] = '\0';
    const char *method = rtsp_method_name(req->method);
    if (v380_digest_verify(&rs->auth, req->authorization, method, uri) ==
        V380_DIGEST_OK) {
        return true;
    }
    /* live555/VLC signs SETUP/PLAY with the DESCRIBE Content-Base instead
     * of the track URL it puts on the request line. */
    if ((c->sdp_base[0] != '\0') && (strcmp(c->sdp_base, uri) != 0)) {
        return v380_digest_verify(&rs->auth, req->authorization, method,
                                  c->sdp_base) == V380_DIGEST_OK;
    }
    return false;
}

static void respond_rtsp_unauthorized(v380_rtsp_server *rs, uint32_t id,
                                      v380_loop *loop,
                                      const v380_rtsp_request *req)
{
    if (!V380_ASSERT(rs != NULL) || !V380_ASSERT(loop != NULL) ||
        !V380_ASSERT(req != NULL) || !V380_ASSERT(id < V380_RTSP_MAX_CLIENTS)) {
        return;
    }
    char challenge[V380_DIGEST_HEADER_MAX];
    size_t clen = 0u;
    if (!v380_digest_challenge(&rs->auth, false, challenge, sizeof(challenge),
                               &clen)) {
        respond_simple(rs, id, loop, req, 500, "Internal Server Error");
        return;
    }
    respond_header(rs, id, loop, req, 401, "Unauthorized", "WWW-Authenticate",
                   challenge);
}

static void handle_request(v380_rtsp_server *rs, uint32_t id, v380_loop *loop,
                           const v380_rtsp_request *req)
{
    if (!V380_ASSERT((rs != NULL) && (loop != NULL) && (req != NULL)) ||
        !V380_ASSERT(id < V380_RTSP_MAX_CLIENTS)) {
        return;
    }
    v380_rtsp_client *c = &rs->clients[id];
    if (!V380_ASSERT(c->active)) {
        return;
    }
    c->requests++;
    rs->stats.requests++;
    if (over_rate_limit(c)) {
        rs->stats.rate_limited++;
        v380_log(V380_LOG_WARN, V380_RTSP_COMPONENT, "rate_limited",
                 "client=%u peer=%s", id, c->peer_ip);
        client_close(rs, id, loop, "rate_limited");
        return;
    }
    if (!rtsp_request_authorized(rs, c, req)) {
        respond_rtsp_unauthorized(rs, id, loop, req);
        return;
    }
    c->last_activity_ms = now_ms();
    /* RFC 2326 session validation applies to every method, not only the
     * media methods: a request that names another session gets 454. */
    if (session_mismatch(c, req)) {
        respond_simple(rs, id, loop, req, 454, "Session Not Found");
        return;
    }
    if (c->wait_sdp && !keeps_pending_describe(req->method)) {
        respond_simple(rs, id, loop, req, 503, "Service Unavailable");
        return;
    }
    dispatch_method(rs, id, loop, req);
}

/* --- receive ---------------------------------------------------------------
 */

/* One "$" frame from the client. Only interleaved RTCP is expected; any
 * frame counts as activity and is otherwise ignored (PLAN.md 11.4). */
static step_result take_frame(v380_rtsp_client *c, size_t *off)
{
    if (!V380_ASSERT((c != NULL) && (off != NULL)) ||
        !V380_ASSERT(*off <= c->rx_len)) {
        return V380_RTSP_STEP_CLOSED;
    }
    size_t avail = c->rx_len - *off;
    if (avail < V380_RTP_INTERLEAVED_HEADER) {
        return V380_RTSP_STEP_MORE;
    }
    const uint8_t *f = c->rx + *off;
    size_t len = (size_t)v380_rtp_frame_len(f);
    if ((V380_RTP_INTERLEAVED_HEADER + len) > avail) {
        if (len <= V380_RTSP_FRAME_RX_MAX) {
            return V380_RTSP_STEP_MORE; /* wait for the whole frame */
        }
        /* Too large to buffer: drop it as it arrives. */
        c->skip_left = (uint32_t)len;
        *off += V380_RTP_INTERLEAVED_HEADER;
        return V380_RTSP_STEP_OK;
    }
    c->rtcp_rx++;
    c->last_activity_ms = now_ms();
    *off += V380_RTP_INTERLEAVED_HEADER + len;
    return V380_RTSP_STEP_OK;
}

/* One request head. The body is skipped as it arrives: no method of this
 * server reads one. A malformed request, or one without the CSeq that
 * RFC 2326 section 12.17 requires, is answered with 400 and the
 * connection is dropped. */
static step_result take_request(v380_rtsp_server *rs, uint32_t id,
                                v380_loop *loop, size_t *off)
{
    if (!V380_ASSERT((rs != NULL) && (loop != NULL) && (off != NULL)) ||
        !V380_ASSERT(id < V380_RTSP_MAX_CLIENTS)) {
        return V380_RTSP_STEP_CLOSED;
    }
    v380_rtsp_client *c = &rs->clients[id];
    if (!V380_ASSERT(*off <= c->rx_len)) {
        return V380_RTSP_STEP_CLOSED;
    }
    v380_rtsp_request req;
    v380_rtsp_req_err rc = v380_rtsp_parse_request(
        (const char *)c->rx + *off, c->rx_len - *off, V380_RTSP_HEAD_MAX, &req);
    if (rc == V380_RTSP_REQ_PARTIAL) {
        return V380_RTSP_STEP_MORE;
    }
    if ((rc == V380_RTSP_REQ_BAD) || !req.has_cseq) {
        rs->stats.bad_requests++;
        v380_log(V380_LOG_WARN, V380_RTSP_COMPONENT, "bad_request",
                 "client=%u peer=%s", id, c->peer_ip);
        respond_simple(rs, id, loop, &req, 400, "Bad Request");
        /* The answer may already have closed an unusable client. */
        if (rs->clients[id].active) {
            client_close(rs, id, loop, "bad_request");
        }
        return V380_RTSP_STEP_CLOSED;
    }
    *off += req.head_len;
    c->skip_left = req.content_length;
    handle_request(rs, id, loop, &req);
    return rs->clients[id].active ? V380_RTSP_STEP_OK : V380_RTSP_STEP_CLOSED;
}

/* Consumes the receive buffer: skipped bytes, interleaved frames, and
 * request heads. Each iteration takes at least one byte, and the buffer
 * size bounds the loop (rule 2). */
static void client_consume(v380_rtsp_server *rs, uint32_t idx, v380_loop *loop)
{
    if (!V380_ASSERT((rs != NULL) && (loop != NULL)) ||
        !V380_ASSERT(idx < V380_RTSP_MAX_CLIENTS)) {
        return;
    }
    v380_rtsp_client *c = &rs->clients[idx];
    size_t off = 0;
    for (size_t step = 0; (off < c->rx_len) && (step < sizeof(c->rx)); step++) {
        if (c->skip_left > 0u) {
            size_t take = c->rx_len - off;
            if ((uint32_t)take > c->skip_left) {
                take = c->skip_left;
            }
            c->skip_left -= (uint32_t)take;
            off += take;
            continue;
        }
        step_result st = (c->rx[off] == V380_RTP_MAGIC)
                             ? take_frame(c, &off)
                             : take_request(rs, idx, loop, &off);
        if (st == V380_RTSP_STEP_CLOSED) {
            /* The handler closed the client and reset its slot: there is
             * no receive buffer left to compact. */
            return;
        }
        if (st != V380_RTSP_STEP_OK) {
            break;
        }
    }
    (void)memmove(c->rx, c->rx + off, c->rx_len - off);
    c->rx_len -= off;
}

static void client_read(v380_rtsp_server *rs, uint32_t idx, v380_loop *loop)
{
    if (!V380_ASSERT((rs != NULL) && (loop != NULL)) ||
        !V380_ASSERT(idx < V380_RTSP_MAX_CLIENTS)) {
        return;
    }
    v380_rtsp_client *c = &rs->clients[idx];
    if (!V380_ASSERT(c->fd >= 0)) {
        return;
    }
    for (int i = 0; i < V380_RTSP_MAX_READS_PER_WAKE; i++) {
        v380_net_err rc =
            v380_net_read(c->fd, c->rx, sizeof(c->rx), &c->rx_len);
        if (rc == V380_NET_ERROR) {
            client_close(rs, idx, loop, "read_error");
            return;
        }
        client_consume(rs, idx, loop);
        if (!rs->clients[idx].active) {
            return;
        }
        if (rc == V380_NET_EOF) {
            client_close(rs, idx, loop, "eof");
            return;
        }
        if (rc == V380_NET_WOULD_BLOCK) {
            return; /* drained for now */
        }
    }
}

void v380_rtsp_on_event(v380_rtsp_server *rs, uint32_t id, v380_loop *loop,
                        uint32_t events)
{
    if (!V380_ASSERT(rs != NULL) || !V380_ASSERT(loop != NULL) ||
        !V380_ASSERT(id < V380_RTSP_MAX_CLIENTS)) {
        return;
    }
    v380_rtsp_client *c = &rs->clients[id];
    if (!V380_ASSERT(c->active)) {
        return;
    }
    /* Pending input is drained before a hangup is acted on, so a request
     * that arrived with the close (TEARDOWN, then EOF) is still served. */
    if ((events & V380_LO_IN) != 0u) {
        client_read(rs, id, loop);
        if (!rs->clients[id].active) {
            return;
        }
    }
    if ((events & V380_LO_ERROR) != 0u) {
        client_close(rs, id, loop, "connection_lost");
        return;
    }
    if ((events & V380_LO_OUT) != 0u) {
        flush(rs, id, loop);
    }
}

/* --- listener --------------------------------------------------------------
 */

/* Finds a free client slot while enforcing the per-IP cap. Returns false and
 * updates the rejection counters when no slot can be granted. */
static bool pick_client_slot(v380_rtsp_server *rs, const v380_ip_addr *peer,
                             uint32_t *slot_out)
{
    if (!V380_ASSERT((rs != NULL) && (peer != NULL) && (slot_out != NULL))) {
        return false;
    }
    uint32_t idx = V380_RTSP_MAX_CLIENTS;
    uint32_t same_ip = 0;
    uint32_t nonplaying = 0;
    for (uint32_t i = 0; i < V380_RTSP_MAX_CLIENTS; i++) {
        if (!rs->clients[i].active) {
            if (idx == V380_RTSP_MAX_CLIENTS) {
                idx = i;
            }
        } else if (v380_net_ip_equal(&rs->clients[i].peer_addr, peer)) {
            same_ip++;
            if (rs->clients[i].state != V380_RTSP_CS_PLAYING) {
                nonplaying++;
            }
        }
    }
    bool ip_full = (same_ip >= V380_RTSP_MAX_PER_IP) ||
                   (nonplaying >= V380_RTSP_MAX_NONPLAYING_PER_IP);
    if ((idx == V380_RTSP_MAX_CLIENTS) || ip_full) {
        if (idx == V380_RTSP_MAX_CLIENTS) {
            rs->stats.rejected_full++;
        } else {
            rs->stats.rejected_ip++;
        }
        v380_log(V380_LOG_DEBUG, V380_RTSP_COMPONENT,
                 (idx == V380_RTSP_MAX_CLIENTS) ? "table_full" : "per_ip_limit",
                 "clients=%u per_ip=%u nonplaying_per_ip=%u",
                 V380_RTSP_MAX_CLIENTS, V380_RTSP_MAX_PER_IP,
                 V380_RTSP_MAX_NONPLAYING_PER_IP);
        return false;
    }
    *slot_out = idx;
    return true;
}

/* Initializes an accepted connection in a free slot. The socket is
 * closed unchanged when the table or the per-IP cap refuses it. */
static void client_add(v380_rtsp_server *rs, v380_loop *loop, int fd,
                       const struct sockaddr_storage *peer, socklen_t plen)
{
    if (!V380_ASSERT((rs != NULL) && (loop != NULL) && (peer != NULL)) ||
        !V380_ASSERT(fd >= 0)) {
        return;
    }
    v380_ip_addr pip;
    if (!v380_net_from_sockaddr((const struct sockaddr *)peer, plen, &pip)) {
        (void)v380_net_close(fd);
        return;
    }
    uint32_t idx = V380_RTSP_MAX_CLIENTS;
    if (!pick_client_slot(rs, &pip, &idx)) {
        /* A refused descriptor has no recovery path. */
        (void)v380_net_close(fd);
        return;
    }
    rs->stats.connections++;
    v380_rtsp_client *c = &rs->clients[idx];
    slot_reset(c);
    c->active = true;
    c->fd = fd;
    c->state = V380_RTSP_CS_NEW;
    c->peer_addr = pip;
    uint64_t now = now_ms();
    c->last_activity_ms = now;
    c->setup_deadline_ms = now + V380_RTSP_SETUP_TIMEOUT_MS;
    struct sockaddr_storage local;
    socklen_t llen = sizeof(local);
    v380_ip_addr lip;
    if ((getsockname(fd, (struct sockaddr *)&local, &llen) != 0) ||
        !v380_net_from_sockaddr((const struct sockaddr *)&local, llen, &lip) ||
        !v380_net_ip_format(&pip, c->peer_ip, sizeof(c->peer_ip)) ||
        !v380_net_ip_format(&lip, c->local_ip, sizeof(c->local_ip))) {
        client_close(rs, idx, loop, "address_failed");
        return;
    }
    c->local_v6 = (lip.family == (uint8_t)AF_INET6);
    /* Latency over throughput; a failure is not fatal (rule 7). */
    const int one = 1;
    (void)setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof(one));
    c->watch = v380_loop_watch(loop, fd, V380_LK_RTSP_CLIENT, idx, V380_LO_IN);
    if (c->watch < 0) {
        c->watch = -1;
        client_close(rs, idx, loop, "watch_failed");
        return;
    }
    client_schedule(rs, idx, loop);
    /* Without a timer the client was closed instead (already logged). */
    if (!rs->clients[idx].active) {
        return;
    }
    v380_log(V380_LOG_DEBUG, V380_RTSP_COMPONENT, "accepted",
             "client=%u peer=%s", idx, c->peer_ip);
}

/* Makes an accepted socket nonblocking and close-on-exec. POSIX.1-2008
 * has no accept4(); the service is single-threaded and never forks, so
 * the short window before the flags are set is harmless. The flag sets
 * are combined as unsigned values: they are bit masks, not integers. */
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
    unsigned int descriptor_flags =
        (unsigned int)fdfl | (unsigned int)FD_CLOEXEC;
    return (fcntl(fd, F_SETFL, (int)flags) == 0) &&
           (fcntl(fd, F_SETFD, (int)descriptor_flags) == 0);
}

void v380_rtsp_accept(v380_rtsp_server *rs, v380_loop *loop)
{
    if (!V380_ASSERT(rs != NULL) || !V380_ASSERT(loop != NULL) ||
        !V380_ASSERT(rs->lfd >= 0)) {
        return;
    }
    for (int i = 0; i < V380_RTSP_MAX_ACCEPTS_PER_WAKE; i++) {
        struct sockaddr_storage peer;
        socklen_t plen = sizeof(peer);
        int fd = accept(rs->lfd, (struct sockaddr *)&peer, &plen);
        if (fd < 0) {
            if (!is_retry_errno(errno)) {
                v380_log(V380_LOG_WARN, V380_RTSP_COMPONENT, "accept_failed",
                         "errno=%d", errno);
            }
            return;
        }
        if (set_socket_flags(fd)) {
            client_add(rs, loop, fd, &peer, plen);
        } else {
            (void)v380_net_close(fd);
        }
    }
}

/* --- startup and shutdown --------------------------------------------------
 */

/* Binds the nonblocking IPv4/IPv6 listener; 0 or a negative errno. */
static int open_listener(v380_rtsp_server *rs, const v380_server_config *cfg)
{
    if (!V380_ASSERT((rs != NULL) && (cfg != NULL))) {
        return -EINVAL;
    }
    int family = (int)cfg->bind_addr.family;
    if ((family != AF_INET) && (family != AF_INET6)) {
        return -EINVAL;
    }
    int fd = socket(family, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
    if (fd < 0) {
        return -errno;
    }
    /* A restart right after a stop must not fail on connections that are
     * still in TIME_WAIT; a failure here is not fatal. */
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
    socklen_t slen = v380_net_to_sockaddr(&cfg->bind_addr, cfg->rtsp_port, &sa);
    if ((slen == 0u) || (bind(fd, (const struct sockaddr *)&sa, slen) != 0) ||
        (listen(fd, V380_RTSP_LISTEN_BACKLOG) != 0)) {
        int err = (slen == 0u) ? EINVAL : errno;
        /* A failed setup has no recovery path for the descriptor. */
        (void)v380_net_close(fd);
        return -err;
    }
    /* Port 0 asks for an ephemeral port; the tests use it. */
    struct sockaddr_storage actual;
    socklen_t alen = sizeof(actual);
    if (getsockname(fd, (struct sockaddr *)&actual, &alen) != 0) {
        int err = errno;
        (void)v380_net_close(fd);
        return -err;
    }
    rs->lfd = fd;
    rs->port = v380_net_sockaddr_port((const struct sockaddr *)&actual);
    return 0;
}

int v380_rtsp_init(v380_rtsp_server *rs, v380_loop *loop,
                   const v380_server_config *cfg, const v380_camera *cams,
                   size_t cam_count)
{
    if (!V380_ASSERT(rs != NULL) || !V380_ASSERT(loop != NULL) ||
        !V380_ASSERT(cfg != NULL) ||
        !V380_ASSERT(cam_count <= V380_CONFIG_MAX_CAMERAS) ||
        !V380_ASSERT((cams != NULL) || (cam_count == 0u))) {
        return -EINVAL;
    }
    (void)memset(rs, 0, sizeof(*rs));
    rs->cams = cams;
    rs->cam_count = cam_count;
    rs->bind_addr = cfg->bind_addr;
    rs->lfd = -1;
    rs->lwatch = -1;
    for (uint32_t i = 0; i < V380_RTSP_MAX_CLIENTS; i++) {
        slot_reset(&rs->clients[i]);
    }
    if (v380_digest_auth_init(&rs->auth, cfg->auth_password_len > 0u,
                              cfg->auth_user,
                              cfg->auth_password) != V380_DIGEST_OK) {
        return -EIO;
    }
    /* Startup-only allocation (rule 3): the chunk pool behind the client
     * media queues; pages are committed only as data reaches them. */
    rs->pool =
        calloc((size_t)V380_RTSP_POOL_CHUNKS, (size_t)V380_RTSP_CHUNK_SIZE);
    if (rs->pool == NULL) {
        v380_digest_auth_zero(&rs->auth);
        v380_log(V380_LOG_ERROR, V380_RTSP_COMPONENT, "pool_alloc_failed",
                 NULL);
        return -ENOMEM;
    }
    for (uint16_t i = 0; i < V380_RTSP_POOL_CHUNKS; i++) {
        rs->free_chunks[i] = i;
    }
    rs->free_count = V380_RTSP_POOL_CHUNKS;
    int rc = open_listener(rs, cfg);
    if (rc == 0) {
        rs->lwatch = v380_loop_watch(loop, rs->lfd, V380_LK_RTSP_LISTENER, 0u,
                                     V380_LO_IN);
        if (rs->lwatch < 0) {
            rc = rs->lwatch;
            rs->lwatch = -1;
        }
    }
    if (rc != 0) {
        close_logged(rs->lfd, "-");
        rs->lfd = -1;
        free(rs->pool);
        rs->pool = NULL;
        v380_digest_auth_zero(&rs->auth);
        v380_log(V380_LOG_ERROR, V380_RTSP_COMPONENT, "listen_failed",
                 "bind=%s port=%u errno=%d", cfg->bind,
                 (unsigned)cfg->rtsp_port, -rc);
        return rc;
    }
    v380_log(V380_LOG_INFO, V380_RTSP_COMPONENT, "listening", "bind=%s port=%u",
             cfg->bind, (unsigned)rs->port);
    return 0;
}

void v380_rtsp_shutdown(v380_rtsp_server *rs, v380_loop *loop)
{
    if (!V380_ASSERT(rs != NULL) || !V380_ASSERT(loop != NULL)) {
        return;
    }
    if (rs->lwatch >= 0) {
        v380_loop_unwatch(loop, rs->lwatch);
        rs->lwatch = -1;
    }
    close_logged(rs->lfd, "-");
    for (uint32_t i = 0; i < V380_RTSP_MAX_CLIENTS; i++) {
        if (rs->clients[i].active) {
            client_close(rs, i, loop, "shutdown");
        }
    }
    free(rs->pool);
    v380_digest_auth_zero(&rs->auth);
    (void)memset(rs, 0, sizeof(*rs));
    rs->lfd = -1;
    rs->lwatch = -1;
    for (uint32_t i = 0; i < V380_RTSP_MAX_CLIENTS; i++) {
        slot_reset(&rs->clients[i]);
    }
    v380_log(V380_LOG_INFO, V380_RTSP_COMPONENT, "stopped", NULL);
}
