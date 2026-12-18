/* SPDX-License-Identifier: GPL-2.0-only */

/* RTSP server (RFC 2326). The service
 * routes listener, control-socket, UDP-RTCP, and timer events here; this
 * module owns the session table and the client send queues. The session,
 * its two tracks, the fan-out, and the liveness model are summarized in
 * include/v380/rtsp.h. */

#include "rtsp_internal.h"

/* True when the request names a session other than this connection's. A
 * request without a Session header uses the connection's own session. */
static bool session_mismatch(const v380_rtsp_client *c,
                             const v380_rtsp_request *req)
{
    if (req->session.n != 0u && req->session.s == NULL) {
        return true; /* without a verifiable session, never accept one */
    }
    if (req->session.n == 0u) {
        return false;
    }
    return !c->bound || (strlen(c->session) != req->session.n) ||
           (memcmp(c->session, req->session.s, req->session.n) != 0);
}

/* Request-rate guard: V380_RTSP_RATE_LIMIT
 * requests per client inside one window. */
static bool over_rate_limit(v380_rtsp_client *c)
{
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
    if (cap <= 0u) {
        return;
    }
    host[0] = '\0';
    /* An empty authority comes back as a null pointer: never copy it. */
    if (v380_rtsp_parse_url(req->url, &url) && (url.authority.n > 0u) &&
        (url.authority.n < cap)) {
        memcpy(host, url.authority.s, url.authority.n);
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
    if (!v380_rtsp_parse_url(url, &u) || u.quality < 0 ||
        (u.has_track && u.track >= (uint32_t)V380_RTSP_TRACKS)) {
        return false;
    }
    for (size_t i = 0; i < rs->cam_count; i++) {
        const v380_camera *cam = &rs->cams[i];
        const char *name = v380_camera_name(cam);
        if ((name[0] == '\0') || (strlen(name) != u.name.n) ||
            (memcmp(name, u.name.s, u.name.n) != 0)) {
            continue;
        }
        v380_stream_info si;
        v380_stream_info_get(cam, (size_t)u.quality, &si);
        out->camera = (uint32_t)i;
        out->quality = (v380_stream_kind)u.quality;
        out->track = (u.has_track && (u.track == 1u)) ? V380_RTSP_TRACK_AUDIO
                                                      : V380_RTSP_TRACK_VIDEO;
        /* The camera exists: its stream must be configured, and the audio
         * track must be offered. */
        return si.configured &&
               ((out->track == V380_RTSP_TRACK_VIDEO) || si.audio_enabled);
    }
    return false;
}

/* The authority of the URLs handed back to the client: the one it used
 * in its request when that was plain, else the server side of the
 * connection. */
static bool authority_of(char *out, size_t cap, const v380_rtsp_server *rs,
                         const v380_rtsp_client *c, const char *host)
{
    int n = 0;
    if (host[0] != '\0') {
        n = snprintf(out, cap, "%s", host);
    } else if (c->local_v6) {
        n = snprintf(out, cap, "[%s]:%u", c->local_ip, (unsigned)rs->port);
    } else {
        n = snprintf(out, cap, "%s:%u", c->local_ip, (unsigned)rs->port);
    }
    if (n < 0 || (size_t)n >= cap) {
        return false;
    }
    return true;
}

/* "rtsp://<authority>/cam/<camera>/<quality>/". */
static bool stream_base(const v380_rtsp_server *rs, uint32_t camera,
                        v380_stream_kind quality, const char *auth, char *out,
                        size_t *out_len)
{
    const char *name = v380_camera_name(&rs->cams[camera]);
    if (auth[0] == '\0' || name[0] == '\0') {
        return false;
    }
    int n = snprintf(out, V380_RTSP_URL_MAX, "rtsp://%s/cam/%s/%s/", auth, name,
                     v380_stream_name(quality));
    if (n < 0 || (size_t)n >= V380_RTSP_URL_MAX) {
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
    if (idx >= V380_RTSP_MAX_CLIENTS) {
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
    if (id >= V380_RTSP_MAX_CLIENTS) {
        return;
    }
    v380_rtsp_client *c = &rs->clients[id];
    if (c->sdp_camera >= rs->cam_count) {
        return; /* no stream was ever selected for this DESCRIBE */
    }
    const v380_camera *cam = &rs->cams[c->sdp_camera];
    v380_camera_info ci;
    v380_camera_info_get(cam, &ci);
    v380_stream_info si;
    v380_stream_info_get(cam, c->sdp_quality, &si);
    char sdp[V380_SDP_MAX];
    size_t sdp_len = 0;
    v380_rtsp_msg m;
    m.len = 0u;
    v380_sdp_input in;
    memset(&in, 0, sizeof(in));
    in.name = ci.name;
    in.quality = c->sdp_quality;
    in.address = c->local_ip;
    in.ipv6 = c->local_v6;
    in.h264 = &si.h264;
    /* The audio track is offered while the stream has audio (SDP);
     * a DESCRIBE never waits for an audio frame to prove it. */
    in.audio = si.audio_enabled;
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
             c->peer_ip, ci.name, v380_stream_name(c->sdp_quality),
             si.h264_valid ? 1 : 0, in.audio ? 1 : 0);
    msg_send(rs, id, loop, &m, (const uint8_t *)sdp, sdp_len);
}

/* Answers the DESCRIBE that waited for SPS/PPS, with them when they
 * arrived in time. */
void complete_describe(v380_rtsp_server *rs, uint32_t id, v380_loop *loop)
{
    if (id >= V380_RTSP_MAX_CLIENTS) {
        return;
    }
    v380_rtsp_client *c = &rs->clients[id];
    if (!c->active || !c->wait_sdp) {
        return; /* nothing is pending on this connection */
    }
    uint32_t sdp_cam = c->sdp_camera;
    v380_stream_kind sdp_qi = c->sdp_quality;
    v380_rtsp_request req;
    memset(&req, 0, sizeof(req));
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
    if (id >= V380_RTSP_MAX_CLIENTS) {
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
    v380_stream_info si;
    v380_stream_info_get(&rs->cams[target.camera], target.quality, &si);
    if (si.h264_valid) {
        /* Warm up an idle on_demand stream while the client sends SETUP. */
        rs->sink->stream_touch(target.camera, target.quality);
        respond_describe(rs, id, loop, req);
        return;
    }
    /* Wait up to 2 s for the parameter sets (SDP). */
    c->wait_sdp = true;
    c->sdp_deadline_ms = now_ms() + V380_RTSP_SDP_WAIT_MS;
    notify_demand(rs, target.camera, target.quality);
    client_schedule(rs, id, loop);
}

/* New session identity: a random 16-character id. */
static bool create_session(v380_rtsp_client *c)
{
    if (v380_crypto_rand_alnum(c->session, V380_RTSP_SESSION_ID_LEN) !=
        V380_CRYPTO_OK) {
        return false;
    }
    /* The id is written without its terminator; the slot was zeroed. */
    return (c->session[V380_RTSP_SESSION_ID_LEN] == '\0');
}

/* New RTP identity of a track: a random SSRC and a random first sequence
 * number, drawn at SETUP so that the answer can name the SSRC. */
static bool create_track(v380_rtsp_track *t)
{
    uint8_t rnd[6];
    if (v380_crypto_rand_bytes(rnd, sizeof(rnd)) != V380_CRYPTO_OK) {
        return false;
    }
    t->ssrc = ((uint32_t)rnd[0] << 24u) | ((uint32_t)rnd[1] << 16u) |
              ((uint32_t)rnd[2] << 8u) | (uint32_t)rnd[3];
    t->seq = ((uint32_t)rnd[4] << 8u) | (uint32_t)rnd[5];
    return true;
}

static const char *transport_name(const v380_rtsp_client *c)
{
    return (c->transport == V380_RTSP_TR_TCP) ? "tcp" : "udp";
}

static const char *track_name(size_t track)
{
    if (track >= V380_RTSP_TRACKS) {
        return "?";
    }
    return (track == V380_RTSP_TRACK_AUDIO) ? "audio" : "video";
}

static void respond_setup(v380_rtsp_server *rs, uint32_t id, v380_loop *loop,
                          const v380_rtsp_request *req,
                          const v380_rtsp_track *t)
{
    if (id >= V380_RTSP_MAX_CLIENTS) {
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
    if (id >= V380_RTSP_MAX_CLIENTS) {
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
             "client=%u peer=%s camera=%s stream=%s track=%s transport=%s", id,
             c->peer_ip, v380_camera_name(&rs->cams[target.camera]),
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
    if (id >= V380_RTSP_MAX_CLIENTS) {
        return;
    }
    v380_rtsp_client *c = &rs->clients[id];
    if (!c->bound || c->camera >= rs->cam_count) {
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
    for (size_t track = 0; ok && (track < V380_RTSP_TRACKS); track++) {
        const v380_rtsp_track *t = &c->track[track];
        if (!t->set_up) {
            continue;
        }
        /* An audio timestamp is where the latest frame ended, which is the
         * time of the next audio packet. Before the first unit of a track
         * the stream names no time. */
        const v380_rtp_timeline *tl = &rs->timeline[c->camera][c->quality];
        uint32_t rtptime = (track == V380_RTSP_TRACK_AUDIO)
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
    if (id >= V380_RTSP_MAX_CLIENTS) {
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
        for (size_t track = 0; track < V380_RTSP_TRACKS; track++) {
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
                 id, c->peer_ip, v380_camera_name(&rs->cams[c->camera]),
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
    if (id >= V380_RTSP_MAX_CLIENTS) {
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
    if (id >= V380_RTSP_MAX_CLIENTS) {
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
    if (!rs->auth.enabled) {
        return true;
    }
    if (!req->has_authorization || req->url.n > V380_DIGEST_URI_MAX ||
        (req->url.s == NULL && req->url.n != 0u)) {
        return false;
    }
    char uri[V380_DIGEST_URI_MAX + 1u];
    if (req->url.n > 0u) {
        memcpy(uri, req->url.s, req->url.n);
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
    if (id >= V380_RTSP_MAX_CLIENTS) {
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
    if (id >= V380_RTSP_MAX_CLIENTS) {
        return;
    }
    v380_rtsp_client *c = &rs->clients[id];
    if (!c->active) {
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
 * frame counts as activity and is otherwise ignored (RTP/RTCP). */
static step_result take_frame(v380_rtsp_client *c, size_t *off)
{
    if (*off > c->rx_len) {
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
    if (id >= V380_RTSP_MAX_CLIENTS) {
        return V380_RTSP_STEP_CLOSED;
    }
    v380_rtsp_client *c = &rs->clients[id];
    if (*off > c->rx_len) {
        return V380_RTSP_STEP_CLOSED;
    }
    v380_rtsp_request req;
    v380_rtsp_req_err rc = v380_rtsp_parse_request(
        (const char *)c->rx + *off, c->rx_len - *off, V380_RTSP_HEAD_MAX, &req);
    if (rc == V380_RTSP_REQ_PARTIAL) {
        return V380_RTSP_STEP_MORE;
    }
    if (rc == V380_RTSP_REQ_BAD || !req.has_cseq) {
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
 * size bounds the loop. */
static void client_consume(v380_rtsp_server *rs, uint32_t idx, v380_loop *loop)
{
    if (idx >= V380_RTSP_MAX_CLIENTS) {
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
    memmove(c->rx, c->rx + off, c->rx_len - off);
    c->rx_len -= off;
}

static void client_read(v380_rtsp_server *rs, uint32_t idx, v380_loop *loop)
{
    if (idx >= V380_RTSP_MAX_CLIENTS) {
        return;
    }
    v380_rtsp_client *c = &rs->clients[idx];
    if (c->fd < 0) {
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
    if (rs == NULL || loop == NULL ||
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
    if (fd < 0) {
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
    if (getsockname(fd, (struct sockaddr *)&local, &llen) != 0 ||
        !v380_net_from_sockaddr((const struct sockaddr *)&local, llen, &lip) ||
        !v380_net_ip_format(&pip, c->peer_ip, sizeof(c->peer_ip)) ||
        !v380_net_ip_format(&lip, c->local_ip, sizeof(c->local_ip))) {
        client_close(rs, idx, loop, "address_failed");
        return;
    }
    c->local_v6 = (lip.family == (uint8_t)AF_INET6);
    /* Latency over throughput; a failure is not fatal (error handling). */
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
 * has no accept4; the service is single-threaded and never forks, so
 * the short window before the flags are set is harmless. The flag sets
 * are combined as unsigned values: they are bit masks, not integers. */
static bool set_socket_flags(int fd)
{
    if (fd < 0) {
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
    if (rs == NULL || loop == NULL || rs->lfd < 0) {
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

static bool rtsp_init_valid(const v380_rtsp_server *rs, const v380_loop *loop,
                            const v380_server_config *cfg,
                            const v380_camera *cams, size_t cam_count,
                            const v380_rtsp_sink *sink)
{
    return rs != NULL && loop != NULL && cfg != NULL &&
           cam_count <= V380_CONFIG_MAX_CAMERAS &&
           (cams != NULL || cam_count == 0u) && sink != NULL &&
           sink->stream_demand != NULL && sink->stream_touch != NULL;
}

int v380_rtsp_init(v380_rtsp_server *rs, v380_loop *loop,
                   const v380_server_config *cfg, const v380_camera *cams,
                   size_t cam_count, const v380_rtsp_sink *sink)
{
    if (!rtsp_init_valid(rs, loop, cfg, cams, cam_count, sink)) {
        return -EINVAL;
    }
    memset(rs, 0, sizeof(*rs));
    rs->cams = cams;
    rs->sink = sink;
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
    /* Startup-only allocation: the chunk pool behind the client
     * media queues; pages are committed only as data reaches them. */
    rs->pool = calloc((size_t)V380_RTSP_POOL_CHUNKS, V380_RTSP_CHUNK_SIZE);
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
    if (rs == NULL || loop == NULL) {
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
    memset(rs, 0, sizeof(*rs));
    rs->lfd = -1;
    rs->lwatch = -1;
    for (uint32_t i = 0; i < V380_RTSP_MAX_CLIENTS; i++) {
        slot_reset(&rs->clients[i]);
    }
    v380_log(V380_LOG_INFO, V380_RTSP_COMPONENT, "stopped", NULL);
}
