/* SPDX-License-Identifier: GPL-2.0-only */

/* Split from rtsp.c; see rtsp_internal.h. */

#include "rtsp_internal.h"

static uint8_t *chunk_ptr(const v380_rtsp_server *rs, uint16_t idx);
static bool pool_take(v380_rtsp_server *rs, uint16_t *idx);
static void pool_give(v380_rtsp_server *rs, uint16_t idx);
static void media_pop(v380_rtsp_server *rs, v380_rtsp_client *c);
static size_t media_head_used(const v380_rtsp_client *c);
static bool advance_frame_end(const uint8_t *head, size_t used, size_t first,
                              size_t *frame_end);
static flush_err media_flush_tcp(v380_rtsp_server *rs, v380_rtsp_client *c);
static flush_err media_flush_udp(v380_rtsp_server *rs, v380_rtsp_client *c,
                                 const v380_rtsp_track *t);
static flush_err audio_flush_tcp(v380_rtsp_client *c);
static flush_err audio_flush_udp(v380_rtsp_client *c, const v380_rtsp_track *t);

/* Pure arithmetic: the caller holds an index the pool handed out. */
static uint8_t *chunk_ptr(const v380_rtsp_server *rs, uint16_t idx)
{
    return rs->pool + ((size_t)idx * V380_RTSP_CHUNK_SIZE);
}

static bool pool_take(v380_rtsp_server *rs, uint16_t *idx)
{
    if (!V380_ASSERT(rs->free_count <= V380_RTSP_POOL_CHUNKS)) {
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
    if (!V380_ASSERT(idx < V380_RTSP_POOL_CHUNKS) ||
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
enq_err media_can_hold(const v380_rtsp_server *rs, const v380_rtsp_client *c,
                       size_t wire_bytes)
{
    if (!V380_ASSERT(c->q_count <= V380_RTSP_QUEUE_CHUNKS)) {
        return V380_RTSP_ENQ_BAD;
    }
    const size_t guaranteed = V380_RTSP_CHUNK_SIZE - V380_RTP_WIRE_MAX + 1u;
    size_t worst = (wire_bytes / guaranteed) + 2u;
    if (((size_t)c->q_count + worst) > V380_RTSP_QUEUE_CHUNKS) {
        return V380_RTSP_ENQ_FULL;
    }
    if (rs->free_count < worst) {
        return V380_RTSP_ENQ_NO_POOL;
    }
    return V380_RTSP_ENQ_OK;
}

/* Appends one interleaved frame (never larger than V380_RTP_WIRE_MAX). */
bool media_append(v380_rtsp_server *rs, v380_rtsp_client *c,
                  const uint8_t *frame, size_t len)
{
    if (!V380_ASSERT(len > 0u) || !V380_ASSERT(len <= V380_RTP_WIRE_MAX) ||
        !V380_ASSERT(c->q_count <= V380_RTSP_QUEUE_CHUNKS)) {
        return false;
    }
    size_t end = 0;
    bool fits = (c->q_count > 0u) && v380_util_size_add(c->q_used, len, &end) &&
                (end <= V380_RTSP_CHUNK_SIZE);
    if (!fits) {
        uint16_t idx = 0;
        if (c->q_count >= V380_RTSP_QUEUE_CHUNKS || !pool_take(rs, &idx)) {
            return false; /* this client's 9 MiB, or the pool, is used up */
        }
        uint32_t slot = (c->q_head + c->q_count) % V380_RTSP_QUEUE_CHUNKS;
        c->q_chunks[slot] = idx;
        c->q_used_ring[slot] = 0u;
        c->q_count++;
        c->q_used = 0u;
    }
    uint32_t last_slot = (c->q_head + c->q_count - 1u) % V380_RTSP_QUEUE_CHUNKS;
    uint16_t last = c->q_chunks[last_slot];
    if (c->q_bytes == 0u) {
        c->queued_since_ms = now_ms(); /* the queue went non-empty */
    }
    memcpy(chunk_ptr(rs, last) + c->q_used, frame, len);
    c->q_used += len;
    c->q_used_ring[last_slot] = (uint32_t)c->q_used;
    c->q_bytes += len;
    return true;
}

/* Releases the head chunk once it was sent completely. */
static void media_pop(v380_rtsp_server *rs, v380_rtsp_client *c)
{
    if (c->q_count <= 0u) {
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
void media_drop(v380_rtsp_server *rs, v380_rtsp_client *c)
{
    if (c->q_count <= 0u && c->q_bytes != 0u) {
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
    if (c->q_count <= 0u) {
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
    if (first > used) {
        return false;
    }
    const size_t max_frames =
        V380_RTSP_CHUNK_SIZE / V380_RTP_INTERLEAVED_HEADER;
    for (size_t step = 0; (*frame_end < first) && (step < max_frames); step++) {
        if ((used - *frame_end) < V380_RTP_INTERLEAVED_HEADER) {
            return false;
        }
        size_t flen = V380_RTP_INTERLEAVED_HEADER +
                      (size_t)v380_rtp_frame_len(head + *frame_end);
        if ((used - *frame_end) < flen) {
            return false;
        }
        *frame_end += flen;
    }
    return *frame_end >= first;
}

/* Finishes a single partially written TCP interleaved video frame so the
 * socket returns to a clean message boundary. */
flush_err media_finish_frame_tcp(v380_rtsp_server *rs, v380_rtsp_client *c)
{
    if ((c->fd < 0 || c->q_count <= 0u) || c->q_frame_end <= c->q_first) {
        return V380_RTSP_FLUSH_ERROR;
    }
    size_t used = media_head_used(c);
    size_t want = c->q_frame_end - c->q_first;
    size_t remaining = want;
    v380_net_err rc = v380_net_write(
        c->fd, chunk_ptr(rs, c->q_chunks[c->q_head]) + c->q_first, &remaining);
    if (remaining > want) {
        return V380_RTSP_FLUSH_ERROR;
    }
    size_t sent = want - remaining;
    if (sent > c->q_bytes) {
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
    if (c->fd < 0) {
        return V380_RTSP_FLUSH_ERROR;
    }
    for (int i = 0; (c->q_count > 0u) && (i < V380_RTSP_MAX_WRITES_PER_WAKE);
         i++) {
        size_t used = media_head_used(c);
        const uint8_t *head = chunk_ptr(rs, c->q_chunks[c->q_head]);
        size_t remaining = used - c->q_first;
        v380_net_err rc = v380_net_write(c->fd, head + c->q_first, &remaining);
        if (remaining > used) {
            return V380_RTSP_FLUSH_ERROR;
        }
        size_t sent = (used - c->q_first) - remaining;
        if (sent > c->q_bytes) {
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
    if (t->rtp_fd < 0 || t->rtcp_fd < 0) {
        return V380_RTSP_FLUSH_ERROR;
    }
    for (int i = 0; (c->q_count > 0u) && (i < V380_RTSP_MAX_UDP_SENDS_PER_WAKE);
         i++) {
        size_t used = media_head_used(c);
        const uint8_t *f = chunk_ptr(rs, c->q_chunks[c->q_head]) + c->q_first;
        if ((used - c->q_first) < V380_RTP_INTERLEAVED_HEADER) {
            return V380_RTSP_FLUSH_ERROR;
        }
        size_t len = (size_t)v380_rtp_frame_len(f);
        size_t total = V380_RTP_INTERLEAVED_HEADER + len;
        if (total > (used - c->q_first)) {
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
        if ((size_t)n != len) {
            return V380_RTSP_FLUSH_ERROR;
        }
        if (total > c->q_bytes) {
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

/* Appends one interleaved frame of the audio track; false when the queue is
 * full. */
bool audio_push(v380_rtsp_client *c, const uint8_t *frame, size_t len)
{
    if (!V380_ASSERT(len > 0u) ||
        !V380_ASSERT(len <= V380_RTSP_AUDIO_FRAME_MAX) ||
        !V380_ASSERT(c->audio_count <= V380_RTSP_AUDIO_Q_PACKETS)) {
        return false;
    }
    if (c->audio_count == V380_RTSP_AUDIO_Q_PACKETS) {
        return false; /* full: audio is dropped, never the video chunks */
    }
    uint32_t slot =
        (c->audio_head + c->audio_count) % V380_RTSP_AUDIO_Q_PACKETS;
    memcpy(c->audio_q[slot].frame, frame, len);
    c->audio_q[slot].len = (uint16_t)len;
    c->audio_q[slot].sent = 0u;
    c->audio_count++;
    return true;
}

/* Drops the queued audio of a client that is leaving. */
void audio_drop(v380_rtsp_client *c)
{
    c->audio_head = 0u;
    c->audio_count = 0u;
}

/* Drops every queued audio slot behind an in-flight TCP interleaved frame,
 * keeping only that slot's unsent tail so TCP framing stays intact. */
void audio_drop_keep_inflight(v380_rtsp_client *c)
{
    if ((c->transport == V380_RTSP_TR_TCP) && (c->audio_count > 0u) &&
        (c->audio_q[c->audio_head].sent > 0u)) {
        c->audio_count = 1u;
        return;
    }
    audio_drop(c);
}

/* Sends the remaining bytes of the head audio slot over TCP; returns OK once
 * complete or would-block, popping the slot on completion. */
flush_err audio_send_head_tcp(v380_rtsp_client *c)
{
    if (c->fd < 0 || c->audio_count <= 0u) {
        return V380_RTSP_FLUSH_ERROR;
    }
    v380_rtsp_audio_slot *s = &c->audio_q[c->audio_head];
    size_t pending = (size_t)s->len - (size_t)s->sent;
    v380_net_err rc = v380_net_write(c->fd, s->frame + s->sent, &pending);
    if (pending > ((size_t)s->len - (size_t)s->sent)) {
        return V380_RTSP_FLUSH_ERROR;
    }
    size_t sent = ((size_t)s->len - (size_t)s->sent) - pending;
    if ((size_t)s->sent + sent > (size_t)s->len) {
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
    if (c->fd < 0) {
        return V380_RTSP_FLUSH_ERROR;
    }
    for (int i = 0;
         (c->audio_count > 0u) && (i < V380_RTSP_MAX_AUDIO_SENDS_PER_WAKE);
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
static flush_err audio_flush_udp(v380_rtsp_client *c, const v380_rtsp_track *t)
{
    if (t->rtp_fd < 0 || t->rtcp_fd < 0) {
        return V380_RTSP_FLUSH_ERROR;
    }
    for (int i = 0;
         (c->audio_count > 0u) && (i < V380_RTSP_MAX_AUDIO_SENDS_PER_WAKE);
         i++) {
        const v380_rtsp_audio_slot *s = &c->audio_q[c->audio_head];
        size_t len = (size_t)v380_rtp_frame_len(s->frame);
        if ((size_t)s->len != (V380_RTP_INTERLEAVED_HEADER + len)) {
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
        if ((size_t)n != len) {
            return V380_RTSP_FLUSH_ERROR;
        }
        c->audio_head = (c->audio_head + 1u) % V380_RTSP_AUDIO_Q_PACKETS;
        c->audio_count--;
    }
    return V380_RTSP_FLUSH_OK;
}

/* Appends one interleaved frame to the send queue of a track: the chunk
 * ring for the video, the audio ring for the audio. */
bool track_append(v380_rtsp_server *rs, v380_rtsp_client *c, size_t track,
                  const uint8_t *frame, size_t len)
{
    if (track >= V380_RTSP_TRACKS) {
        return false;
    }
    if (track == V380_RTSP_TRACK_AUDIO) {
        return audio_push(c, frame, len);
    }
    return media_append(rs, c, frame, len);
}

/* Sends what the queue of a set-up track and its sockets take now. */
flush_err track_flush(v380_rtsp_server *rs, v380_rtsp_client *c, size_t track)
{
    if (track >= V380_RTSP_TRACKS) {
        return V380_RTSP_FLUSH_ERROR;
    }
    bool audio = (track == V380_RTSP_TRACK_AUDIO);
    if (!c->track[track].set_up) {
        return V380_RTSP_FLUSH_OK; /* nothing was ever queued here */
    }
    if (c->transport == V380_RTSP_TR_TCP) {
        return audio ? audio_flush_tcp(c) : media_flush_tcp(rs, c);
    }
    return audio ? audio_flush_udp(c, &c->track[track])
                 : media_flush_udp(rs, c, &c->track[track]);
}

bool ctrl_append(v380_rtsp_client *c, const uint8_t *data, size_t len)
{
    if (c->ctrl_len > sizeof(c->ctrl)) {
        return false;
    }
    size_t end = 0;
    if (!v380_util_size_add(c->ctrl_len, len, &end) || end > sizeof(c->ctrl)) {
        return false;
    }
    memcpy(c->ctrl + c->ctrl_len, data, len);
    c->ctrl_len = end;
    return true;
}

flush_err ctrl_flush(v380_rtsp_client *c)
{
    if (c->ctrl_len == 0u) {
        return V380_RTSP_FLUSH_OK;
    }
    size_t remaining = c->ctrl_len;
    v380_net_err rc = v380_net_write(c->fd, c->ctrl, &remaining);
    if (remaining > c->ctrl_len) {
        return V380_RTSP_FLUSH_ERROR;
    }
    size_t sent = c->ctrl_len - remaining;
    if (sent > 0u) {
        memmove(c->ctrl, c->ctrl + sent, remaining);
        c->ctrl_len = remaining;
    }
    return (rc == V380_NET_ERROR) ? V380_RTSP_FLUSH_ERROR : V380_RTSP_FLUSH_OK;
}

/* Drops every queued video frame behind an in-flight TCP interleaved frame,
 * keeping only the unsent tail of that one frame so TCP framing stays intact
 * across a camera reconnect. */
void media_drop_keep_inflight(v380_rtsp_server *rs, v380_rtsp_client *c)
{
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
