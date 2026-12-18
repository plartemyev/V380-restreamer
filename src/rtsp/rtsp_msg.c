/* SPDX-License-Identifier: GPL-2.0-only */

/* RTSP text parsing (RFC 2326): the request line, the headers this
 * server needs (CSeq, Session, Transport, Content-Length), and the stream
 * URL shape. Pure functions over caller buffers; no I/O. Every scan is
 * bounded by the buffer length and an explicit cap (rule 2). */

#include "v380/rtsp.h"

#include "v380/assert.h"

#include <string.h>

#define V380_RTSP_VERSION "RTSP/1.0"
#define V380_RTSP_MAX_TRANSPORTS 16
#define V380_RTSP_MAX_NUMBER_DIGITS 10
#define V380_RTSP_NPOS SIZE_MAX

static const struct {
    const char *name;
    v380_rtsp_method method;
} v380_rtsp_methods[] = {
    {"OPTIONS", V380_RTSP_M_OPTIONS},
    {"DESCRIBE", V380_RTSP_M_DESCRIBE},
    {"SETUP", V380_RTSP_M_SETUP},
    {"PLAY", V380_RTSP_M_PLAY},
    {"TEARDOWN", V380_RTSP_M_TEARDOWN},
    {"GET_PARAMETER", V380_RTSP_M_GET_PARAMETER},
    {"SET_PARAMETER", V380_RTSP_M_SET_PARAMETER},
};

/* Offset of the next CRLF at or after pos, or V380_RTSP_NPOS. */
static size_t find_crlf(const char *s, size_t len, size_t pos)
{
    if (!V380_ASSERT((s != NULL) || (len == 0u)) || !V380_ASSERT(pos <= len)) {
        return V380_RTSP_NPOS;
    }
    for (size_t i = pos; (i + 1u) < len; i++) {
        if ((s[i] == '\r') && (s[i + 1u] == '\n')) {
            return i;
        }
    }
    return V380_RTSP_NPOS;
}

static bool is_blank(char c)
{
    return (c == ' ') || (c == '\t');
}

/* RFC 7230 tchar: the characters allowed in a method token. */
static bool is_tchar(char c)
{
    if (((c >= '0') && (c <= '9')) || ((c >= 'A') && (c <= 'Z')) ||
        ((c >= 'a') && (c <= 'z'))) {
        return true;
    }
    return (strchr("!#$%&'*+-.^_`|~", c) != NULL);
}

static v380_rtsp_span span_trim(v380_rtsp_span in)
{
    if (!V380_ASSERT((in.s != NULL) || (in.n == 0u))) {
        in.s = NULL;
        in.n = 0u;
    }
    while ((in.n > 0u) && is_blank(in.s[0])) {
        in.s++;
        in.n--;
    }
    while ((in.n > 0u) && is_blank(in.s[in.n - 1u])) {
        in.n--;
    }
    return in;
}

static bool span_is(v380_rtsp_span s, const char *text)
{
    /* An empty span carries a null pointer, which memcmp never sees. */
    if (!V380_ASSERT(text != NULL) ||
        !V380_ASSERT((s.n == 0u) || (s.s != NULL))) {
        return false;
    }
    return (s.n == strlen(text)) && (memcmp(s.s, text, s.n) == 0);
}

static char lower(char c)
{
    return ((c >= 'A') && (c <= 'Z')) ? (char)(c + ('a' - 'A')) : c;
}

static bool span_icase(v380_rtsp_span s, const char *text)
{
    if (!V380_ASSERT(text != NULL) ||
        !V380_ASSERT((s.n == 0u) || (s.s != NULL))) {
        return false;
    }
    if (s.n != strlen(text)) {
        return false;
    }
    for (size_t i = 0; i < s.n; i++) {
        if (lower(s.s[i]) != lower(text[i])) {
            return false;
        }
    }
    return true;
}

/* Unsigned decimal token, at most ten digits and at most max. */
static bool parse_number(v380_rtsp_span s, uint32_t max, uint32_t *out)
{
    if (!V380_ASSERT(out != NULL) ||
        !V380_ASSERT((s.n == 0u) || (s.s != NULL))) {
        return false;
    }
    if ((s.n == 0u) || (s.n > V380_RTSP_MAX_NUMBER_DIGITS)) {
        return false;
    }
    uint64_t v = 0;
    for (size_t i = 0; i < s.n; i++) {
        if ((s.s[i] < '0') || (s.s[i] > '9')) {
            return false;
        }
        v = (v * 10u) + (uint64_t)(s.s[i] - '0');
    }
    if (v > (uint64_t)max) {
        return false;
    }
    *out = (uint32_t)v;
    return true;
}

/* "A" or "A-B" (A <= B <= max); a lone port selects A+1 as the second
 * one, the RTCP convention of RFC 3550. */
static bool parse_port_pair(v380_rtsp_span s, uint32_t max, uint32_t *lo,
                            uint32_t *hi)
{
    if (!V380_ASSERT((lo != NULL) && (hi != NULL)) ||
        !V380_ASSERT((s.n == 0u) || (s.s != NULL))) {
        return false;
    }
    size_t dash = 0;
    while ((dash < s.n) && (s.s[dash] != '-')) {
        dash++;
    }
    v380_rtsp_span a = {s.s, dash};
    if (!parse_number(a, max, lo)) {
        return false;
    }
    if (dash >= s.n) {
        *hi = *lo + 1u;
        return *hi <= max;
    }
    v380_rtsp_span b = {s.s + dash + 1u, s.n - dash - 1u};
    if (!parse_number(b, max, hi)) {
        return false;
    }
    return *lo <= *hi;
}

typedef struct {
    bool multicast;
    bool interleaved;
    uint32_t rtp_channel;
    uint32_t rtcp_channel;
    bool ports;
    uint32_t rtp_port;
    uint32_t rtcp_port;
} transport_params;

/* One "name[=value]" parameter of a transport alternative. */
static void parse_transport_param(v380_rtsp_span tok, transport_params *p)
{
    if (!V380_ASSERT(p != NULL) ||
        !V380_ASSERT((tok.n == 0u) || (tok.s != NULL))) {
        return; /* nothing to record */
    }
    size_t eq = 0;
    while ((eq < tok.n) && (tok.s[eq] != '=')) {
        eq++;
    }
    v380_rtsp_span name = span_trim((v380_rtsp_span){tok.s, eq});
    v380_rtsp_span value = {NULL, 0};
    if (eq < tok.n) {
        value = span_trim((v380_rtsp_span){tok.s + eq + 1u, tok.n - eq - 1u});
    }
    if (span_icase(name, "multicast")) {
        p->multicast = true;
    } else if (span_icase(name, "interleaved")) {
        p->interleaved =
            parse_port_pair(value, 255u, &p->rtp_channel, &p->rtcp_channel);
    } else if (span_icase(name, "client_port")) {
        p->ports = parse_port_pair(value, 65535u, &p->rtp_port, &p->rtcp_port);
    }
    /* unicast, mode, destination, ssrc, and unknown parameters are not
     * needed: this server only serves unicast. */
}

/* One comma-separated transport alternative. */
static void parse_transport_item(v380_rtsp_span item,
                                 v380_rtsp_transport_req *sel)
{
    if (!V380_ASSERT(sel != NULL) ||
        !V380_ASSERT((item.n == 0u) || (item.s != NULL))) {
        return; /* an empty alternative offers nothing */
    }
    transport_params p;
    (void)memset(&p, 0, sizeof(p));
    v380_rtsp_span id = {NULL, 0};
    size_t pos = 0;
    while (pos < item.n) {
        size_t semi = pos;
        while ((semi < item.n) && (item.s[semi] != ';')) {
            semi++;
        }
        v380_rtsp_span tok =
            span_trim((v380_rtsp_span){item.s + pos, semi - pos});
        if (pos == 0u) {
            id = tok;
        } else if (tok.n > 0u) {
            parse_transport_param(tok, &p);
        }
        pos = (semi < item.n) ? (semi + 1u) : item.n;
    }
    if (span_icase(id, "RTP/AVP/TCP") && p.interleaved) {
        sel->kind = V380_RTSP_TR_TCP;
        sel->rtp_channel = (uint8_t)p.rtp_channel;
        sel->rtcp_channel = (uint8_t)p.rtcp_channel;
    } else if ((span_icase(id, "RTP/AVP") || span_icase(id, "RTP/AVP/UDP")) &&
               !p.multicast && p.ports) {
        sel->kind = V380_RTSP_TR_UDP;
        sel->client_rtp_port = (uint16_t)p.rtp_port;
        sel->client_rtcp_port = (uint16_t)p.rtcp_port;
    }
}

/* The comma-separated alternatives of one Transport header; the first
 * supported one wins and later alternatives are not examined. */
static void parse_transport_list(v380_rtsp_span list,
                                 v380_rtsp_transport_req *sel)
{
    if (!V380_ASSERT(sel != NULL) ||
        !V380_ASSERT((list.n == 0u) || (list.s != NULL))) {
        return;
    }
    size_t pos = 0;
    for (int alt = 0; (pos < list.n) && (alt < V380_RTSP_MAX_TRANSPORTS);
         alt++) {
        size_t comma = pos;
        while ((comma < list.n) && (list.s[comma] != ',')) {
            comma++;
        }
        v380_rtsp_span item =
            span_trim((v380_rtsp_span){list.s + pos, comma - pos});
        if ((item.n > 0u) && (sel->kind == V380_RTSP_TR_NONE)) {
            parse_transport_item(item, sel);
        }
        if (comma >= list.n) {
            return;
        }
        pos = comma + 1u;
    }
}

/* The Session header carries the identifier and optional parameters
 * ("<id>;timeout=..."): only the identifier token is kept. */
static bool parse_session(v380_rtsp_span value, v380_rtsp_span *out)
{
    if (!V380_ASSERT(out != NULL) ||
        !V380_ASSERT((value.n == 0u) || (value.s != NULL))) {
        return false;
    }
    size_t semi = 0;
    while ((semi < value.n) && (value.s[semi] != ';')) {
        semi++;
    }
    v380_rtsp_span id = span_trim((v380_rtsp_span){value.s, semi});
    if (id.n == 0u) {
        return false;
    }
    *out = id;
    return true;
}

/* One header line. Unknown headers are ignored; duplicates of the
 * headers that are used are rejected. */
static bool parse_header(const char *line, size_t len, v380_rtsp_request *out)
{
    if (!V380_ASSERT(out != NULL) ||
        !V380_ASSERT((line != NULL) || (len == 0u))) {
        return false;
    }
    size_t colon = 0;
    while ((colon < len) && (line[colon] != ':')) {
        colon++;
    }
    if (colon == len) {
        return false; /* a header field without a colon */
    }
    v380_rtsp_span name = span_trim((v380_rtsp_span){line, colon});
    v380_rtsp_span value =
        span_trim((v380_rtsp_span){line + colon + 1u, len - colon - 1u});
    if (name.n == 0u) {
        return false;
    }
    if (span_icase(name, "cseq")) {
        if (out->has_cseq || !parse_number(value, UINT32_MAX, &out->cseq)) {
            return false;
        }
        out->has_cseq = true;
    } else if (span_icase(name, "session")) {
        if ((out->session.n != 0u) || !parse_session(value, &out->session)) {
            return false;
        }
    } else if (span_icase(name, "transport")) {
        if (out->transport.kind == V380_RTSP_TR_NONE) {
            parse_transport_list(value, &out->transport);
        }
    } else if (span_icase(name, "content-length")) {
        if (out->has_content_length ||
            !parse_number(value, V380_RTSP_BODY_MAX, &out->content_length)) {
            return false;
        }
        out->has_content_length = true;
    } else if (span_icase(name, "authorization")) {
        if (out->has_authorization || (value.n > V380_DIGEST_HEADER_MAX)) {
            return false;
        }
        if (value.n > 0u) {
            (void)memcpy(out->authorization, value.s, value.n);
        }
        out->authorization[value.n] = '\0';
        out->has_authorization = true;
    }
    return true;
}

/* "METHOD SP request-target SP RTSP/1.0". */
static bool parse_request_line(const char *line, size_t len,
                               v380_rtsp_request *out)
{
    if (!V380_ASSERT(out != NULL) ||
        !V380_ASSERT((line != NULL) || (len == 0u))) {
        return false;
    }
    size_t method_len = 0;
    while ((method_len < len) && (line[method_len] != ' ')) {
        if (!is_tchar(line[method_len])) {
            return false;
        }
        method_len++;
    }
    size_t target = method_len + 1u;
    size_t end = target;
    while ((end < len) && (line[end] != ' ')) {
        end++;
    }
    if ((method_len == 0u) || (method_len >= len) ||
        (line[method_len] != ' ') || (end == target) || (end >= len) ||
        (line[end] != ' ')) {
        return false;
    }
    v380_rtsp_span version = {line + end + 1u, len - end - 1u};
    if (!span_is(version, V380_RTSP_VERSION)) {
        return false;
    }
    out->method = V380_RTSP_M_UNSUPPORTED;
    v380_rtsp_span method = {line, method_len};
    for (size_t i = 0;
         i < (sizeof(v380_rtsp_methods) / sizeof(v380_rtsp_methods[0])); i++) {
        if (span_is(method, v380_rtsp_methods[i].name)) {
            out->method = v380_rtsp_methods[i].method;
        }
    }
    out->url = (v380_rtsp_span){line + target, end - target};
    return true;
}

/* True when bytes [pos, end) contain a NUL byte: request text never
 * does, so this is garbage and not an unfinished request. */
static bool has_nul(const char *head, size_t pos, size_t end)
{
    if (!V380_ASSERT((head != NULL) || (end == 0u)) ||
        !V380_ASSERT(pos <= end)) {
        return true; /* a range that cannot be read is not request text */
    }
    return memchr(head + pos, '\0', end - pos) != NULL;
}

v380_rtsp_req_err v380_rtsp_parse_request(const char *head, size_t len,
                                          size_t cap, v380_rtsp_request *out)
{
    if (!V380_ASSERT((head != NULL) || (len == 0u)) ||
        !V380_ASSERT(out != NULL) || !V380_ASSERT(cap > 0u)) {
        return V380_RTSP_REQ_BAD;
    }
    (void)memset(out, 0, sizeof(*out));
    if (len == 0u) {
        return V380_RTSP_REQ_PARTIAL;
    }
    size_t limit = (len < cap) ? len : cap;
    size_t eol = find_crlf(head, limit, 0);
    if (eol == V380_RTSP_NPOS) {
        /* No complete request line yet. */
        return has_nul(head, 0, limit)
                   ? V380_RTSP_REQ_BAD
                   : ((len < cap) ? V380_RTSP_REQ_PARTIAL : V380_RTSP_REQ_BAD);
    }
    /* Only the head is text: interleaved binary frames may follow it in
     * the same read, so the NUL check stops at the head's last line. */
    if (has_nul(head, 0, eol) || !parse_request_line(head, eol, out)) {
        return V380_RTSP_REQ_BAD;
    }
    size_t pos = eol + 2u;
    for (unsigned lines = 0; lines <= V380_RTSP_MAX_HEADERS; lines++) {
        eol = find_crlf(head, limit, pos);
        if (eol == V380_RTSP_NPOS) {
            return has_nul(head, pos, limit)
                       ? V380_RTSP_REQ_BAD
                       : ((len < cap) ? V380_RTSP_REQ_PARTIAL
                                      : V380_RTSP_REQ_BAD);
        }
        if (eol == pos) {
            out->head_len = pos + 2u;
            return V380_RTSP_REQ_OK;
        }
        if (has_nul(head, pos, eol) ||
            !parse_header(head + pos, eol - pos, out)) {
            return V380_RTSP_REQ_BAD;
        }
        pos = eol + 2u;
    }
    return V380_RTSP_REQ_BAD; /* more than V380_RTSP_MAX_HEADERS headers */
}

/* The authority is echoed into Content-Base and RTP-Info, so it must be
 * plain host[:port] characters. */
static bool authority_plain(v380_rtsp_span a)
{
    if (!V380_ASSERT((a.n == 0u) || (a.s != NULL))) {
        return false; /* nothing valid to echo */
    }
    for (size_t i = 0; i < a.n; i++) {
        char c = a.s[i];
        if (((c >= '0') && (c <= '9')) || ((c >= 'A') && (c <= 'Z')) ||
            ((c >= 'a') && (c <= 'z')) || (c == '.') || (c == '-') ||
            (c == ':') || (c == '[') || (c == ']')) {
            continue;
        }
        return false;
    }
    return true;
}

/* Splits the part after "/cam/": "<name>[/<sd|hd>][/trackID=<n>][/]".
 * pos is the offset just past "/cam/". */
static bool parse_stream_path(v380_rtsp_span url, size_t pos,
                              v380_rtsp_url *out)
{
    /* A position past the target ("/cam/") names no stream: input-derived,
     * so it is a normal rejection, not an assertion. */
    if (!V380_ASSERT((out != NULL) && (url.s != NULL)) || (pos >= url.n)) {
        return false;
    }
    size_t end = pos;
    while ((end < url.n) && (url.s[end] != '/')) {
        end++;
    }
    v380_rtsp_span name = {url.s + pos, end - pos};
    if ((name.n == 0u) || (name.n > V380_CONFIG_NAME_MAX)) {
        return false;
    }
    out->name = name;
    out->quality = -1;
    if (end >= url.n) {
        return true;
    }
    pos = end + 1u;
    if (pos >= url.n) {
        return true; /* trailing slash */
    }
    end = pos;
    while ((end < url.n) && (url.s[end] != '/')) {
        end++;
    }
    v380_rtsp_span quality = {url.s + pos, end - pos};
    if (span_is(quality, "sd")) {
        out->quality = V380_STREAM_SD;
    } else if (span_is(quality, "hd")) {
        out->quality = V380_STREAM_HD;
    } else {
        return false;
    }
    if (end >= url.n) {
        return true;
    }
    pos = end + 1u;
    if (pos >= url.n) {
        return true; /* trailing slash */
    }
    /* One trailing slash after the track token is the optional path
     * terminator documented for this URL shape. */
    v380_rtsp_span track = {url.s + pos, url.n - pos};
    if ((track.n > 0u) && (track.s[track.n - 1u] == '/')) {
        track.n--;
    }
    const char prefix[] = "trackID=";
    if ((track.n <= sizeof(prefix) - 1u) ||
        (memcmp(track.s, prefix, sizeof(prefix) - 1u) != 0)) {
        return false;
    }
    v380_rtsp_span id = {track.s + sizeof(prefix) - 1u,
                         track.n - (sizeof(prefix) - 1u)};
    if (!parse_number(id, V380_STREAM_COUNT, &out->track)) {
        return false;
    }
    out->has_track = true;
    return true;
}

bool v380_rtsp_parse_url(v380_rtsp_span url, v380_rtsp_url *out)
{
    if (!V380_ASSERT((url.s != NULL) || (url.n == 0u)) ||
        !V380_ASSERT(out != NULL)) {
        return false;
    }
    (void)memset(out, 0, sizeof(*out));
    size_t pos = 0;
    const char scheme[] = "rtsp://";
    if ((url.n >= sizeof(scheme) - 1u) &&
        span_icase((v380_rtsp_span){url.s, sizeof(scheme) - 1u}, scheme)) {
        size_t slash = sizeof(scheme) - 1u;
        while ((slash < url.n) && (url.s[slash] != '/')) {
            slash++;
        }
        v380_rtsp_span authority = {url.s + sizeof(scheme) - 1u,
                                    slash - (sizeof(scheme) - 1u)};
        if ((authority.n > 0u) && (authority.n <= V380_RTSP_AUTHORITY_MAX) &&
            authority_plain(authority)) {
            out->authority = authority;
        }
        pos = slash;
    }
    const char prefix[] = "/cam/";
    if ((url.n - pos < sizeof(prefix) - 1u) ||
        (memcmp(url.s + pos, prefix, sizeof(prefix) - 1u) != 0)) {
        return false;
    }
    return parse_stream_path(url, pos + (sizeof(prefix) - 1u), out);
}
