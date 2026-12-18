/* SPDX-License-Identifier: GPL-2.0-only */

/* Split from rtsp.c; see rtsp_internal.h. */

#include "rtsp_internal.h"

static bool udp_bind_addr(const v380_ip_addr *bind_addr,
                          const v380_ip_addr *peer_addr, v380_ip_addr *out);
static bool bind_dgram(const v380_ip_addr *local, uint16_t port, int *fd,
                       uint16_t *bound);
static bool open_udp_pair(const v380_ip_addr *bind_addr,
                          const v380_ip_addr *peer_addr, int *rtp_fd,
                          int *rtcp_fd, uint16_t *port);
static bool open_udp(v380_rtsp_server *rs, uint32_t idx, v380_loop *loop,
                     const v380_rtsp_transport_req *tr, v380_rtsp_track *t);
static bool channels_free(const v380_rtsp_client *c, const v380_rtsp_track *t,
                          uint8_t rtp, uint8_t rtcp);

/* Releases the UDP socket pair of a track (also when its SETUP repeats or
 * moves the session to TCP). */
void close_track_udp(v380_rtsp_client *c, v380_rtsp_track *t, v380_loop *loop)
{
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
void close_udp_tracks(v380_rtsp_client *c, v380_loop *loop)
{
    for (size_t track = 0; track < V380_RTSP_TRACKS; track++) {
        close_track_udp(c, &c->track[track], loop);
    }
}

/* Picks the local address for a UDP socket of the client's address family:
 * the configured bind address when the families match, or 0.0.0.0 when a
 * dual-stack "::" listener serves an IPv4-mapped client. */
static bool udp_bind_addr(const v380_ip_addr *bind_addr,
                          const v380_ip_addr *peer_addr, v380_ip_addr *out)
{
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
    v380_ip_addr local;
    if (!udp_bind_addr(bind_addr, peer_addr, &local)) {
        return false;
    }
    for (int attempt = 0; attempt < V380_RTSP_UDP_BIND_ATTEMPTS; attempt++) {
        int a = -1;
        uint16_t pa = 0;
        if (!bind_dgram(&local, 0, &a, &pa) || pa == 0u || (pa & 1u) != 0u) {
            close_logged(a, "-");
            continue;
        }
        int b = -1;
        uint16_t pb = 0;
        if (!bind_dgram(&local, (uint16_t)(pa + 1u), &b, &pb) ||
            pb != (uint16_t)(pa + 1u)) {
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
    if (rs == NULL || id >= V380_RTSP_MAX_CLIENTS) {
        return;
    }
    v380_rtsp_client *c = &rs->clients[id];
    if (!c->active) {
        return;
    }
    uint8_t buf[2048];
    /* Every set-up track has an RTCP socket of its own. */
    for (size_t track = 0; track < V380_RTSP_TRACKS; track++) {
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
            c->last_activity_ms =
                now_ms(); /* receiver reports keep the session */
        }
    }
}

/* Binds, watches, and aims the UDP socket pair of one track at the client's
 * ports. The channel tag of a queued frame selects its socket: UDP has no
 * channels on the wire, so two distinct values are all it takes. */
static bool open_udp(v380_rtsp_server *rs, uint32_t idx, v380_loop *loop,
                     const v380_rtsp_transport_req *tr, v380_rtsp_track *t)
{
    if (idx >= V380_RTSP_MAX_CLIENTS) {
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
static bool channels_free(const v380_rtsp_client *c, const v380_rtsp_track *t,
                          uint8_t rtp, uint8_t rtcp)
{
    for (size_t track = 0; track < V380_RTSP_TRACKS; track++) {
        const v380_rtsp_track *other = &c->track[track];
        if (other == t || !other->set_up || c->transport != V380_RTSP_TR_TCP) {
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
bool setup_transport(v380_rtsp_server *rs, uint32_t id, v380_loop *loop,
                     const v380_rtsp_request *req, v380_rtsp_track *t)
{
    if (id >= V380_RTSP_MAX_CLIENTS) {
        return false;
    }
    v380_rtsp_client *c = &rs->clients[id];
    const v380_rtsp_transport_req *tr = &req->transport;
    if (tr->kind == V380_RTSP_TR_NONE) {
        respond_simple(rs, id, loop, req, 461, "Unsupported Transport");
        return false;
    }
    /* The session keeps the transport of its first SETUP. */
    if ((c->transport != V380_RTSP_TR_NONE) && (tr->kind != c->transport)) {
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
