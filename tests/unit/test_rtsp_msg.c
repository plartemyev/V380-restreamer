/* SPDX-License-Identifier: GPL-2.0-only */

/* RTSP request parser unit tests (PLAN.md section 17: "RTSP parser:
 * methods, headers, CSeq, Session, Transport, malformed/oversized
 * requests") plus the stream URL shape. */

#include "test_util.h"
#include "v380/rtsp.h"

#include <stdio.h>
#include <string.h>

#define HEAD_CAP V380_RTSP_HEAD_MAX

static v380_rtsp_span sp(const char *s)
{
    v380_rtsp_span r = {s, strlen(s)};
    return r;
}

static bool span_eq(v380_rtsp_span s, const char *text)
{
    return (s.n == strlen(text)) && (memcmp(s.s, text, s.n) == 0);
}

/* Parses text as it arrived in one piece. */
static v380_rtsp_req_err parse(const char *text, v380_rtsp_request *out)
{
    return v380_rtsp_parse_request(text, strlen(text), HEAD_CAP, out);
}

static int options_request(void)
{
    static const char req[] = "OPTIONS * RTSP/1.0\r\nCSeq: 1\r\n\r\n";
    v380_rtsp_request out;
    CHECK(parse(req, &out) == V380_RTSP_REQ_OK);
    CHECK(out.method == V380_RTSP_M_OPTIONS);
    CHECK(out.has_cseq && (out.cseq == 1u));
    CHECK(span_eq(out.url, "*"));
    CHECK(out.head_len == sizeof(req) - 1u);
    CHECK((out.session.n == 0u) && !out.has_content_length);
    CHECK(out.transport.kind == V380_RTSP_TR_NONE);
    return 0;
}

/* Every header the server needs, with mixed case names, an unknown
 * header, and the largest CSeq. */
static int setup_request_fields(void)
{
    static const char req[] =
        "SETUP rtsp://192.0.2.1:8554/cam/front/sd/trackID=0 RTSP/1.0\r\n"
        "CSeq: 4294967295\r\n"
        "Session: abc123;timeout=60\r\n"
        "Transport: RTP/AVP/TCP;unicast;interleaved=2-3\r\n"
        "User-Agent: test\r\n"
        "Authorization: Digest username=\"v380\", response=\"abc\"\r\n"
        "content-length: 0\r\n"
        "\r\n";
    v380_rtsp_request out;
    CHECK(parse(req, &out) == V380_RTSP_REQ_OK);
    CHECK(out.method == V380_RTSP_M_SETUP);
    CHECK(out.has_cseq && (out.cseq == UINT32_MAX));
    CHECK(span_eq(out.session, "abc123"));
    CHECK(out.transport.kind == V380_RTSP_TR_TCP);
    CHECK((out.transport.rtp_channel == 2u) &&
          (out.transport.rtcp_channel == 3u));
    CHECK(out.has_content_length && (out.content_length == 0u));
    CHECK(out.has_authorization);
    CHECK(strcmp(out.authorization,
                 "Digest username=\"v380\", response=\"abc\"") == 0);
    CHECK(out.head_len == sizeof(req) - 1u);
    return 0;
}

/* A head that arrives byte by byte is PARTIAL until its last byte. */
static int partial_until_complete(void)
{
    static const char req[] =
        "DESCRIBE rtsp://h/cam/a/sd RTSP/1.0\r\nCSeq: 7\r\n\r\n";
    v380_rtsp_request out;
    for (size_t i = 0; i < sizeof(req) - 1u; i++) {
        CHECK(v380_rtsp_parse_request(req, i, HEAD_CAP, &out) ==
              V380_RTSP_REQ_PARTIAL);
    }
    CHECK(parse(req, &out) == V380_RTSP_REQ_OK);
    CHECK(out.cseq == 7u);
    return 0;
}

/* More headers than a request may carry (CSeq included), and more bytes
 * than a head may occupy, are rejected instead of buffered. */
static int header_limits(void)
{
    static char req[HEAD_CAP + 64];
    v380_rtsp_request out;
    int n = snprintf(req, sizeof(req), "OPTIONS * RTSP/1.0\r\nCSeq: 1\r\n");
    for (int i = 0; i < V380_RTSP_MAX_HEADERS - 1; i++) {
        n += snprintf(req + n, sizeof(req) - (size_t)n, "X-Pad-%d: 0\r\n", i);
    }
    (void)snprintf(req + n, sizeof(req) - (size_t)n, "\r\n");
    CHECK(v380_rtsp_parse_request(req, strlen(req), HEAD_CAP, &out) ==
          V380_RTSP_REQ_OK);
    (void)snprintf(req + n, sizeof(req) - (size_t)n, "X-One-More: 1\r\n\r\n");
    CHECK(v380_rtsp_parse_request(req, strlen(req), HEAD_CAP, &out) ==
          V380_RTSP_REQ_BAD);
    (void)memset(req, 'A', sizeof(req));
    CHECK(v380_rtsp_parse_request(req, HEAD_CAP - 1u, HEAD_CAP, &out) ==
          V380_RTSP_REQ_PARTIAL);
    CHECK(v380_rtsp_parse_request(req, HEAD_CAP, HEAD_CAP, &out) ==
          V380_RTSP_REQ_BAD);
    return 0;
}

static int malformed_requests(void)
{
    static const char *const bad[] = {
        "GET / HTTP/1.1\r\n\r\n",                 /* not RTSP/1.0 */
        "PLAY*\r\n\r\n",                          /* no request line */
        "OPTIONS * RTSP/2.0\r\nCSeq: 1\r\n\r\n",  /* wrong version */
        "OPTIONS  * RTSP/1.0\r\nCSeq: 1\r\n\r\n", /* empty target */
        "OPTIONS *  RTSP/1.0\r\nCSeq: 1\r\n\r\n", /* bad spacing */
        "OPTIONS * RTSP/1.0\r\nCSeq: x\r\n\r\n",
        "OPTIONS * RTSP/1.0\r\nCSeq: 1\r\nCSeq: 2\r\n\r\n",
        "OPTIONS * RTSP/1.0\r\nCSeq: 99999999999\r\n\r\n",
        "OPTIONS * RTSP/1.0\r\nSession: \r\nCSeq: 1\r\n\r\n",
        "OPTIONS * RTSP/1.0\r\nX-Broken\r\nCSeq: 1\r\n\r\n",
        "OPTIONS * RTSP/1.0\r\nContent-Length: 65537\r\nCSeq: 1\r\n\r\n",
        "OPTIONS * RTSP/1.0\r\nContent-Length: -1\r\nCSeq: 1\r\n\r\n",
        ("OPTIONS * RTSP/1.0\r\nCSeq: 1\r\nAuthorization: Digest x\r\n"
         "Authorization: Digest y\r\n\r\n"),
        "OPTIONS\001 * RTSP/1.0\r\nCSeq: 1\r\n\r\n", /* control char */
    };
    static const char nul[] = "OPTIONS * RTSP/1.0\r\nCSeq: \0\r\n\r\n";
    static const char pause[] = "PAUSE * RTSP/1.0\r\nCSeq: 1\r\n\r\n";
    v380_rtsp_request out;
    for (size_t i = 0; i < (sizeof(bad) / sizeof(bad[0])); i++) {
        CHECK(parse(bad[i], &out) == V380_RTSP_REQ_BAD);
    }
    CHECK(v380_rtsp_parse_request(nul, sizeof(nul) - 1u, HEAD_CAP, &out) ==
          V380_RTSP_REQ_BAD);
    /* A method this server does not implement parses, so that it can be
     * answered with 405; a request without CSeq is left to the server. */
    CHECK(parse(pause, &out) == V380_RTSP_REQ_OK);
    CHECK(out.method == V380_RTSP_M_UNSUPPORTED);
    CHECK(parse("OPTIONS * RTSP/1.0\r\n\r\n", &out) == V380_RTSP_REQ_OK);
    CHECK(!out.has_cseq);
    /* No input yet is a partial head, not an error. */
    CHECK(v380_rtsp_parse_request(NULL, 0u, HEAD_CAP, &out) ==
          V380_RTSP_REQ_PARTIAL);
    CHECK(parse("OPTIONS * RTSP/1.0\r\nCSeq: 1\r\n\r\n", NULL) ==
          V380_RTSP_REQ_BAD);
    return 0;
}

/* Set when transport_of() could not build or parse its request. */
static bool g_transport_error;

/* Parses a SETUP whose Transport header is the given value; a failed
 * parse reads as "no transport" and is flagged for the caller. */
static v380_rtsp_transport_req transport_of(const char *value)
{
    char req[512];
    v380_rtsp_request out;
    v380_rtsp_transport_req none;
    int n =
        snprintf(req, sizeof(req),
                 "SETUP * RTSP/1.0\r\nCSeq: 1\r\nTransport: %s\r\n\r\n", value);
    (void)memset(&none, 0, sizeof(none));
    if (!((n > 0) && ((size_t)n < sizeof(req))) ||
        (parse(req, &out) != V380_RTSP_REQ_OK)) {
        g_transport_error = true;
        return none;
    }
    return out.transport;
}

static int transport_selection(void)
{
    v380_rtsp_transport_req t;
    t = transport_of("RTP/AVP/TCP;unicast;interleaved=0-1");
    CHECK((t.kind == V380_RTSP_TR_TCP) && (t.rtp_channel == 0u) &&
          (t.rtcp_channel == 1u));
    /* A lone interleaved channel takes the next one for RTCP. */
    t = transport_of("RTP/AVP/TCP;interleaved=4");
    CHECK((t.kind == V380_RTSP_TR_TCP) && (t.rtp_channel == 4u) &&
          (t.rtcp_channel == 5u));
    t = transport_of("rtp/avp/tcp;UNICAST;INTERLEAVED=0-1;mode=PLAY");
    CHECK(t.kind == V380_RTSP_TR_TCP);
    t = transport_of("RTP/AVP;unicast;client_port=5000-5001;mode=PLAY");
    CHECK((t.kind == V380_RTSP_TR_UDP) && (t.client_rtp_port == 5000u) &&
          (t.client_rtcp_port == 5001u));
    t = transport_of("RTP/AVP/UDP;client_port=6000");
    CHECK((t.kind == V380_RTSP_TR_UDP) && (t.client_rtp_port == 6000u) &&
          (t.client_rtcp_port == 6001u));
    /* Alternatives: the first supported one wins, in either order. */
    t = transport_of("RTP/AVP;multicast, RTP/AVP/TCP;unicast;interleaved=0-1");
    CHECK(t.kind == V380_RTSP_TR_TCP);
    t = transport_of(
        "RTP/AVP/TCP;unicast;interleaved=5-6, RTP/AVP;unicast;client_port=1-2");
    CHECK((t.kind == V380_RTSP_TR_TCP) && (t.rtp_channel == 5u));
    t = transport_of("RTP/AVP/TCP;unicast;interleaved=300-400, "
                     "RTP/AVP;unicast;client_port=1-2");
    CHECK((t.kind == V380_RTSP_TR_UDP) && (t.client_rtp_port == 1u));
    CHECK(!g_transport_error);
    return 0;
}

/* Nothing this server can honour: multicast, other profiles, or a
 * transport without the parameters it needs. */
static int transport_unsupported(void)
{
    static const char *const none[] = {
        "RTP/AVP;multicast",
        "RTP/AVP;unicast",                     /* no client_port */
        "RTP/AVP/TCP;unicast",                 /* no interleaved */
        "RTP/AVP/TCP;unicast;interleaved=1-0", /* reversed */
        "RTP/AVP/TCP;unicast;interleaved=1-x",
        "RTP/AVP;unicast;client_port=70000",
        "RTP/AVP;unicast;client_port=9000-8000",
        "RTP/AVP;unicast;client_port=",
        "TCP",
        "RTP/AVP/UDP;multicast;client_port=1-2",
    };
    for (size_t i = 0; i < (sizeof(none) / sizeof(none[0])); i++) {
        CHECK(transport_of(none[i]).kind == V380_RTSP_TR_NONE);
    }
    CHECK(!g_transport_error); /* each one was a well-formed request */
    return 0;
}

static int url_shapes(void)
{
    static const char full[] = "rtsp://192.0.2.1:8554/cam/front/sd";
    static const char hd[] = "rtsp://host/cam/drive/hd/";
    static const char track[] = "rtsp://host/cam/a-1_b/sd/trackID=0";
    static const char track_slash[] = "rtsp://host/cam/a-1_b/sd/trackID=0/";
    static const char path[] = "/cam/x/hd/trackID=0";
    v380_rtsp_url u;
    CHECK(v380_rtsp_parse_url(sp(full), &u));
    CHECK((span_eq(u.authority, "192.0.2.1:8554") && span_eq(u.name, "front") &&
           (u.quality == V380_STREAM_SD) && !u.has_track));
    CHECK(v380_rtsp_parse_url(sp(hd), &u));
    CHECK((span_eq(u.authority, "host") && span_eq(u.name, "drive") &&
           (u.quality == V380_STREAM_HD) && !u.has_track));
    CHECK(v380_rtsp_parse_url(sp(track), &u));
    CHECK((span_eq(u.name, "a-1_b") && u.has_track && (u.track == 0u)));
    CHECK(v380_rtsp_parse_url(sp(track_slash), &u));
    CHECK((span_eq(u.name, "a-1_b") && u.has_track && (u.track == 0u)));
    CHECK(v380_rtsp_parse_url(sp(path), &u));
    CHECK((u.authority.n == 0u) && (u.quality == V380_STREAM_HD));
    CHECK(v380_rtsp_parse_url(sp("RTSP://Host/cam/x/sd"), &u));
    CHECK((span_eq(u.authority, "Host") && (u.quality == V380_STREAM_SD)));
    CHECK(
        v380_rtsp_parse_url(sp("rtsp://[2001:db8::1]:8554/cam/front/sd"), &u));
    CHECK((span_eq(u.authority, "[2001:db8::1]:8554") &&
           span_eq(u.name, "front") && (u.quality == V380_STREAM_SD)));
    return 0;
}

/* Only the one path shape is accepted; anything else is not a stream of
 * this server. An authority with user information is never echoed back. */
static int url_rejects(void)
{
    static const char *const bad[] = {
        "*",
        "/cam/",
        "rtsp://h/cam/",
        "/cam/front/4k",
        "/cam/front/sd/trackID=",
        "/cam/front/sd/trackID=0/extra",
        "/cam/front/sd/trackID=0//",
        "/cam/front/sd/other",
        "/cam//sd",
        "/cams/front/sd",
        "http://host/cam/front/sd",
        "rtsp://host",
    };
    v380_rtsp_url u;
    for (size_t i = 0; i < (sizeof(bad) / sizeof(bad[0])); i++) {
        CHECK(!v380_rtsp_parse_url(sp(bad[i]), &u));
    }
    CHECK(!v380_rtsp_parse_url(sp("/cam/0123456789012345678901234567890123456"
                                  "78901234567890123456789012345/sd"),
                               &u));
    /* A camera without a quality is a valid shape; the server's handlers
     * require one and answer 404. */
    CHECK(v380_rtsp_parse_url(sp("/cam/front"), &u));
    CHECK(span_eq(u.name, "front") && (u.quality < 0) && !u.has_track);
    /* A track other than the video one parses; the server answers 404. */
    CHECK(v380_rtsp_parse_url(sp("/cam/front/sd/trackID=1"), &u));
    CHECK(u.has_track && (u.track == 1u));
    CHECK(v380_rtsp_parse_url(sp("rtsp://user:secret@host/cam/front/sd"), &u));
    CHECK((u.authority.n == 0u) && span_eq(u.name, "front"));
    CHECK(!v380_rtsp_parse_url(sp("rtsp://host/cam/front/sd/trackID=999999"),
                               &u));
    CHECK(!v380_rtsp_parse_url(sp(""), &u));
    CHECK(!v380_rtsp_parse_url(sp("/cam/front/sd"), NULL));
    return 0;
}

/* A request may share a read with the binary frames that follow it: a
 * live555 client sends its RTCP receiver report right behind a TEARDOWN.
 * The head ends at its blank line and the frames are not inspected. */
static int binary_after_head(void)
{
    static const char req[] =
        "TEARDOWN rtsp://192.0.2.1:8554/cam/front/sd/ RTSP/1.0\r\n"
        "CSeq: 6\r\n"
        "User-Agent: LibVLC/3.0.24 (LIVE555 Streaming Media v2026.10.24)\r\n"
        "Session: 0123456789abcdef\r\n"
        "\r\n";
    static const uint8_t rr[12] = {'$', 1, 0, 8, 0x80, 201, 0, 1, 0, 0, 0, 1};
    uint8_t buf[256];
    v380_rtsp_request out;
    size_t head = sizeof(req) - 1u;
    (void)memcpy(buf, req, head);
    /* The whole frame behind the head, and every partial prefix of it. */
    for (size_t extra = 0; extra <= sizeof(rr); extra++) {
        (void)memcpy(buf + head, rr, extra);
        CHECK(v380_rtsp_parse_request((const char *)buf, head + extra, HEAD_CAP,
                                      &out) == V380_RTSP_REQ_OK);
        CHECK((out.method == V380_RTSP_M_TEARDOWN) && (out.cseq == 6u) &&
              (out.head_len == head));
    }
    /* A NUL byte inside the head is refused wherever it sits. */
    for (size_t i = 0; i < head; i++) {
        uint8_t saved = buf[i];
        buf[i] = 0;
        CHECK(v380_rtsp_parse_request((const char *)buf, head, HEAD_CAP,
                                      &out) == V380_RTSP_REQ_BAD);
        buf[i] = saved;
    }
    /* ...and so is one in an unfinished header line. */
    static const char partial[] = "OPTIONS * RTSP/1.0\r\nCSeq: \0";
    CHECK(v380_rtsp_parse_request(partial, sizeof(partial) - 1u, HEAD_CAP,
                                  &out) == V380_RTSP_REQ_BAD);
    return 0;
}

int main(void)
{
    RUN(options_request);
    RUN(setup_request_fields);
    RUN(partial_until_complete);
    RUN(header_limits);
    RUN(malformed_requests);
    RUN(binary_after_head);
    RUN(transport_selection);
    RUN(transport_unsupported);
    RUN(url_shapes);
    RUN(url_rejects);
    return test_report();
}
