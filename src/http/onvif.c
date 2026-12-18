/* SPDX-License-Identifier: GPL-2.0-only */

/* ONVIF SOAP 1.2 Device, Media, and PTZ services (PLAN.md sections 12.2 and
 * 12.3). Uses the bounded XML tokenizer (src/http/xml.c) with zero dynamic
 * allocation and fixed upper bounds on every loop (rules 2 and 3). */

#include "v380/onvif.h"

#include "v380/assert.h"
#include "v380/log.h"
#include "v380/ptz.h"
#include "v380/service.h"
#include "v380/xml.h"

#include <math.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#define V380_ONVIF_TOKEN_MAX 128u

#define SOAP_NS_HEAD                                                           \
    "<?xml version=\"1.0\" encoding=\"UTF-8\"?>"                               \
    "<s:Envelope xmlns:s=\"http://www.w3.org/2003/05/soap-envelope\" "         \
    "xmlns:tds=\"http://www.onvif.org/ver10/device/wsdl\" "                    \
    "xmlns:trt=\"http://www.onvif.org/ver10/media/wsdl\" "                     \
    "xmlns:tptz=\"http://www.onvif.org/ver20/ptz/wsdl\" "                      \
    "xmlns:tt=\"http://www.onvif.org/ver10/schema\"><s:Body>"
#define SOAP_NS_TAIL "</s:Body></s:Envelope>"

typedef struct {
    char *buf;
    size_t cap;
    size_t len;
    bool overflow;
} xml_buf;

typedef struct {
    char action[V380_XML_MAX_NAME + 1];
    char profile_token[V380_ONVIF_TOKEN_MAX];
    char config_token[V380_ONVIF_TOKEN_MAX];
    char timeout_str[32];
    bool has_pantilt;
    bool bad_pantilt;
    bool has_zoom;
    double pan_x;
    double tilt_y;
} soap_req;

static bool xbuf_printf(xml_buf *b, const char *fmt, ...) V380_PRINTF_FMT(2, 3);

static bool xbuf_printf(xml_buf *b, const char *fmt, ...)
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

static bool write_fault(char *out, size_t out_cap, size_t *out_len,
                        unsigned *http_status, unsigned status,
                        const char *code, const char *subcode,
                        const char *reason)
{
    if (!V380_ASSERT(out != NULL) || !V380_ASSERT(out_len != NULL) ||
        !V380_ASSERT(http_status != NULL) || !V380_ASSERT(code != NULL) ||
        !V380_ASSERT(subcode != NULL) || !V380_ASSERT(reason != NULL)) {
        return false;
    }
    xml_buf b = {out, out_cap, 0u, false};
    bool ok = xbuf_printf(
        &b,
        "%s<s:Fault><s:Code><s:Value>s:%s</s:Value>"
        "<s:Subcode><s:Value>ter:%s</s:Value></s:Subcode></s:Code>"
        "<s:Reason><s:Text xml:lang=\"en\">%s</s:Text></s:Reason>"
        "</s:Fault>%s",
        SOAP_NS_HEAD, code, subcode, reason, SOAP_NS_TAIL);
    if (!ok) {
        return false;
    }
    *out_len = b.len;
    *http_status = status;
    return true;
}

/* Parses a finite decimal floating-point attribute value (e.g. "-0.5"). */
static bool parse_velocity_num(const char *s, double *out)
{
    if (!V380_ASSERT(s != NULL) || !V380_ASSERT(out != NULL)) {
        return false;
    }
    if (s[0] == '\0') {
        return false;
    }
    char *end = NULL;
    double v = strtod(s, &end);
    if ((end == s) || (end == NULL) || (*end != '\0') || !isfinite(v) ||
        (v < -10.0) || (v > 10.0)) {
        return false;
    }
    *out = v;
    return true;
}

/* Parses an ISO-8601 seconds duration ("PT0.5S", "PT2S", "PT1.25S") into ms. */
static bool parse_iso_timeout(const char *s, uint32_t *ms_out)
{
    if (!V380_ASSERT(s != NULL) || !V380_ASSERT(ms_out != NULL)) {
        return false;
    }
    size_t n = strlen(s);
    if ((n < 4u) || (s[0] != 'P') || (s[1] != 'T') || (s[n - 1u] != 'S')) {
        return false;
    }
    char num[24];
    size_t num_len = n - 3u;
    if ((num_len == 0u) || (num_len >= sizeof(num))) {
        return false;
    }
    (void)memcpy(num, s + 2, num_len);
    num[num_len] = '\0';
    double sec = 0.0;
    if (!parse_velocity_num(num, &sec) || (sec <= 0.0)) {
        return false;
    }
    double ms = sec * 1000.0;
    if (ms > (double)V380_PTZ_STOP_MAX_MS) {
        ms = (double)V380_PTZ_STOP_MAX_MS;
    } else if (ms < (double)V380_PTZ_STOP_MIN_MS) {
        ms = (double)V380_PTZ_STOP_MIN_MS;
    }
    *ms_out = (uint32_t)ms;
    return true;
}

/* Copies trimmed text into dst[0..cap) (bounded; ignores pure whitespace). */
static void capture_trimmed(const char *src, size_t len, char *dst, size_t cap)
{
    if (!V380_ASSERT((src != NULL) && (dst != NULL)) ||
        !V380_ASSERT(cap > 0u)) {
        return;
    }
    size_t a = 0u;
    size_t b = len;
    while ((a < b) && ((src[a] == ' ') || (src[a] == '\t') ||
                       (src[a] == '\r') || (src[a] == '\n'))) {
        a++;
    }
    while ((b > a) && ((src[b - 1u] == ' ') || (src[b - 1u] == '\t') ||
                       (src[b - 1u] == '\r') || (src[b - 1u] == '\n'))) {
        b--;
    }
    size_t n = b - a;
    if ((n > 0u) && (n < cap)) {
        (void)memcpy(dst, src + a, n);
        dst[n] = '\0';
    }
}

/* Extracts PanTilt/Zoom attributes from a START token inside a SOAP action. */
static void parse_action_start(const v380_xml_token *tok, soap_req *req,
                               char *field, size_t field_cap)
{
    if (!V380_ASSERT((tok != NULL) && (req != NULL) && (field != NULL)) ||
        !V380_ASSERT(field_cap > 0u)) {
        return;
    }
    const char *loc = v380_xml_local_name(tok->name);
    if (!tok->self_closing) {
        (void)snprintf(field, field_cap, "%s", loc);
    }
    if (strcmp(loc, "PanTilt") == 0) {
        const char *xs = v380_xml_attr(tok, "x");
        const char *ys = v380_xml_attr(tok, "y");
        if ((xs != NULL) && (ys != NULL) &&
            parse_velocity_num(xs, &req->pan_x) &&
            parse_velocity_num(ys, &req->tilt_y)) {
            req->has_pantilt = true;
        } else {
            req->bad_pantilt = true;
        }
    } else if (strcmp(loc, "Zoom") == 0) {
        req->has_zoom = true;
    }
}

/* Applies one SOAP token inside Envelope -> Body while tracking action name
 * and scalar text elements (ProfileToken, ConfigurationToken, Timeout). */
static void handle_body_token(const v380_xml_token *tok, soap_req *req,
                              char *field, size_t field_cap)
{
    if (!V380_ASSERT((tok != NULL) && (req != NULL) && (field != NULL)) ||
        !V380_ASSERT(field_cap > 0u)) {
        return;
    }
    if (tok->kind == V380_XML_TOK_START) {
        if ((tok->depth == 3u) && (req->action[0] == '\0')) {
            (void)snprintf(req->action, sizeof(req->action), "%s",
                           v380_xml_local_name(tok->name));
        } else if (tok->depth >= 4u) {
            parse_action_start(tok, req, field, field_cap);
        }
    } else if (tok->kind == V380_XML_TOK_END) {
        field[0] = '\0';
    } else if ((tok->kind == V380_XML_TOK_TEXT) && (field[0] != '\0')) {
        if (strcmp(field, "ProfileToken") == 0) {
            capture_trimmed(tok->text, tok->text_len, req->profile_token,
                            sizeof(req->profile_token));
        } else if (strcmp(field, "ConfigurationToken") == 0) {
            capture_trimmed(tok->text, tok->text_len, req->config_token,
                            sizeof(req->config_token));
        } else if (strcmp(field, "Timeout") == 0) {
            capture_trimmed(tok->text, tok->text_len, req->timeout_str,
                            sizeof(req->timeout_str));
        }
    }
}

/* Validates SOAP Envelope/Body structure and extracts the action + fields.
 * Always scans to EOF so malformed trailing XML or DTDs are rejected. */
static v380_xml_err parse_soap(const char *xml, size_t len, soap_req *req)
{
    if (!V380_ASSERT((xml != NULL) && (req != NULL))) {
        return V380_XML_E_PARAM;
    }
    (void)memset(req, 0, sizeof(*req));
    v380_xml_parser p;
    v380_xml_token tok;
    v380_xml_init(&p, xml, len);
    bool in_body = false;
    bool saw_envelope = false;
    char field[V380_XML_MAX_NAME + 1];
    field[0] = '\0';
    for (size_t step = 0u; step <= len; step++) {
        v380_xml_err rc = v380_xml_next(&p, &tok);
        if (rc != V380_XML_OK) {
            return rc;
        }
        if (tok.kind == V380_XML_TOK_EOF) {
            return (saw_envelope && (req->action[0] != '\0'))
                       ? V380_XML_OK
                       : V380_XML_E_SYNTAX;
        }
        const char *loc = v380_xml_local_name(tok.name);
        if ((tok.kind == V380_XML_TOK_START) && (tok.depth == 1u)) {
            if (strcmp(loc, "Envelope") != 0) {
                return V380_XML_E_SYNTAX;
            }
            saw_envelope = true;
            continue;
        }
        if ((tok.kind == V380_XML_TOK_START) && (tok.depth == 2u)) {
            in_body = (strcmp(loc, "Body") == 0) && !tok.self_closing;
            continue;
        }
        if ((tok.kind == V380_XML_TOK_END) && (tok.depth == 2u) && in_body) {
            in_body = false;
            field[0] = '\0';
            continue;
        }
        if (in_body) {
            handle_body_token(&tok, req, field, sizeof(field));
        }
    }
    return V380_XML_E_LIMIT;
}

/* Consistent audio predicate between ONVIF and SDP (PLAN.md section 12.2):
 * once a stream has connected, mirrors st->audio_enabled (which also disables
 * audio if legacy 0x16 was seen); before first connect (cold on_demand), uses
 * the configured audio flag. */
static bool stream_has_audio(const v380_camera *cam, size_t qi)
{
    if (!V380_ASSERT(cam != NULL) || !V380_ASSERT(cam->cfg != NULL) ||
        !V380_ASSERT(qi < V380_STREAM_COUNT)) {
        return false;
    }
    const v380_camera_stream *st = &cam->streams[qi];
    if (!st->configured) {
        return false;
    }
    if (st->stats.stream_ups > 0u) {
        return st->audio_enabled;
    }
    return cam->cfg->audio && !st->audio_unsupported;
}

static bool camera_has_audio(const v380_camera *cam)
{
    if (!V380_ASSERT(cam != NULL)) {
        return false;
    }
    return stream_has_audio(cam, V380_STREAM_SD) ||
           stream_has_audio(cam, V380_STREAM_HD);
}

static bool any_camera_ptz(const v380_onvif_ctx *ctx)
{
    if (!V380_ASSERT(ctx != NULL)) {
        return false;
    }
    for (size_t i = 0u; i < ctx->cam_count; i++) {
        if (ctx->cams[i].ptz_cap) {
            return true;
        }
    }
    return false;
}

/* Resolves "<camera>_<sd|hd>" to camera index and quality. */
static bool find_profile(const v380_onvif_ctx *ctx, const char *token,
                         uint32_t *cam_out, v380_stream_kind *qi_out)
{
    if (!V380_ASSERT(ctx != NULL) || !V380_ASSERT(token != NULL) ||
        !V380_ASSERT(cam_out != NULL) || !V380_ASSERT(qi_out != NULL)) {
        return false;
    }
    size_t n = strlen(token);
    if (n < 4u) {
        return false;
    }
    v380_stream_kind qi;
    if (strcmp(token + n - 3u, "_sd") == 0) {
        qi = V380_STREAM_SD;
    } else if (strcmp(token + n - 3u, "_hd") == 0) {
        qi = V380_STREAM_HD;
    } else {
        return false;
    }
    size_t name_len = n - 3u;
    for (size_t i = 0u; i < ctx->cam_count; i++) {
        const v380_camera *cam = &ctx->cams[i];
        if ((cam->cfg != NULL) && (strlen(cam->cfg->name) == name_len) &&
            (memcmp(cam->cfg->name, token, name_len) == 0) &&
            cam->streams[qi].configured) {
            *cam_out = (uint32_t)i;
            *qi_out = qi;
            return true;
        }
    }
    return false;
}

static uint32_t stream_width(const v380_camera_stream *st, size_t qi)
{
    if (!V380_ASSERT(st != NULL)) {
        return 640u;
    }
    if (st->width > 0u) {
        return st->width;
    }
    return (qi == (size_t)V380_STREAM_HD) ? 1280u : 640u;
}

static uint32_t stream_height(const v380_camera_stream *st, size_t qi)
{
    if (!V380_ASSERT(st != NULL)) {
        return 360u;
    }
    if (st->height > 0u) {
        return st->height;
    }
    return (qi == (size_t)V380_STREAM_HD) ? 720u : 360u;
}

/* --- Device service handlers ---------------------------------------------- */

static bool do_get_device_info(const v380_onvif_ctx *ctx, xml_buf *b)
{
    if (!V380_ASSERT(ctx != NULL) || !V380_ASSERT(b != NULL)) {
        return false;
    }
    const char *ver = (ctx->version != NULL) ? ctx->version : "1.1.0";
    return xbuf_printf(
        b,
        "<tds:GetDeviceInformationResponse>"
        "<tds:Manufacturer>V380-Restreamer</tds:Manufacturer>"
        "<tds:Model>V380-LAN-Bridge</tds:Model>"
        "<tds:FirmwareVersion>%s</tds:FirmwareVersion>"
        "<tds:SerialNumber>v380-restreamer</tds:SerialNumber>"
        "<tds:HardwareId>linux</tds:HardwareId>"
        "</tds:GetDeviceInformationResponse>",
        ver);
}

static bool do_get_capabilities(const v380_onvif_ctx *ctx, xml_buf *b)
{
    if (!V380_ASSERT(ctx != NULL) || !V380_ASSERT(b != NULL)) {
        return false;
    }
    bool ok = xbuf_printf(
        b,
        "<tds:GetCapabilitiesResponse><tds:Capabilities>"
        "<tt:Device><tt:XAddr>http://%s:%u/onvif/device_service</tt:XAddr>"
        "</tt:Device>"
        "<tt:Media><tt:XAddr>http://%s:%u/onvif/media_service</tt:XAddr>"
        "<tt:StreamingCapabilities><tt:RTPMulticast>false</tt:RTPMulticast>"
        "<tt:RTP_TCP>true</tt:RTP_TCP><tt:RTP_RTSP_TCP>true</tt:RTP_RTSP_TCP>"
        "</tt:StreamingCapabilities></tt:Media>",
        ctx->host, (unsigned)ctx->http_port, ctx->host,
        (unsigned)ctx->http_port);
    if (ok && any_camera_ptz(ctx)) {
        ok = xbuf_printf(
            b,
            "<tt:PTZ><tt:XAddr>http://%s:%u/onvif/ptz_service</tt:XAddr>"
            "</tt:PTZ>",
            ctx->host, (unsigned)ctx->http_port);
    }
    return ok &&
           xbuf_printf(b, "</tds:Capabilities></tds:GetCapabilitiesResponse>");
}

static bool do_get_services(const v380_onvif_ctx *ctx, xml_buf *b)
{
    if (!V380_ASSERT(ctx != NULL) || !V380_ASSERT(b != NULL)) {
        return false;
    }
    bool ok = xbuf_printf(
        b,
        "<tds:GetServicesResponse>"
        "<tds:Service>"
        "<tds:Namespace>http://www.onvif.org/ver10/device/wsdl</tds:Namespace>"
        "<tds:XAddr>http://%s:%u/onvif/device_service</tds:XAddr>"
        "<tds:Version><tt:Major>2</tt:Major><tt:Minor>42</tt:Minor>"
        "</tds:Version></tds:Service>"
        "<tds:Service>"
        "<tds:Namespace>http://www.onvif.org/ver10/media/wsdl</tds:Namespace>"
        "<tds:XAddr>http://%s:%u/onvif/media_service</tds:XAddr>"
        "<tds:Version><tt:Major>2</tt:Major><tt:Minor>42</tt:Minor>"
        "</tds:Version></tds:Service>",
        ctx->host, (unsigned)ctx->http_port, ctx->host,
        (unsigned)ctx->http_port);
    if (ok && any_camera_ptz(ctx)) {
        ok = xbuf_printf(
            b,
            "<tds:Service>"
            "<tds:Namespace>http://www.onvif.org/ver20/ptz/wsdl</tds:Namespace>"
            "<tds:XAddr>http://%s:%u/onvif/ptz_service</tds:XAddr>"
            "<tds:Version><tt:Major>2</tt:Major><tt:Minor>0</tt:Minor>"
            "</tds:Version></tds:Service>",
            ctx->host, (unsigned)ctx->http_port);
    }
    return ok && xbuf_printf(b, "</tds:GetServicesResponse>");
}

static bool do_get_datetime(xml_buf *b)
{
    if (!V380_ASSERT(b != NULL)) {
        return false;
    }
    struct timespec ts;
    if (clock_gettime(CLOCK_REALTIME, &ts) != 0) {
        ts.tv_sec = 0;
    }
    struct tm utc;
    (void)memset(&utc, 0, sizeof(utc));
    if (gmtime_r(&ts.tv_sec, &utc) == NULL) {
        return false;
    }
    return xbuf_printf(
        b,
        "<tds:GetSystemDateAndTimeResponse><tds:SystemDateAndTime>"
        "<tt:DateTimeType>Manual</tt:DateTimeType>"
        "<tt:DaylightSavings>false</tt:DaylightSavings>"
        "<tt:TimeZone><tt:TZ>UTC0</tt:TZ></tt:TimeZone>"
        "<tt:UTCDateTime><tt:Time><tt:Hour>%d</tt:Hour>"
        "<tt:Minute>%d</tt:Minute><tt:Second>%d</tt:Second></tt:Time>"
        "<tt:Date><tt:Year>%d</tt:Year><tt:Month>%d</tt:Month>"
        "<tt:Day>%d</tt:Day></tt:Date></tt:UTCDateTime>"
        "</tds:SystemDateAndTime></tds:GetSystemDateAndTimeResponse>",
        utc.tm_hour, utc.tm_min, utc.tm_sec, utc.tm_year + 1900,
        utc.tm_mon + 1, utc.tm_mday);
}

/* --- Media service handlers ----------------------------------------------- */

static bool append_audio_encoder_cfg(xml_buf *b, const char *tag,
                                     const char *name, const char *qname)
{
    if (!V380_ASSERT((b != NULL) && (tag != NULL) && (name != NULL) &&
                     (qname != NULL))) {
        return false;
    }
    return xbuf_printf(
        b,
        "<%s token=\"aec_%s_%s\">"
        "<tt:Name>aec_%s_%s</tt:Name><tt:UseCount>1</tt:UseCount>"
        "<tt:Encoding>G711</tt:Encoding><tt:Bitrate>64</tt:Bitrate>"
        "<tt:SampleRate>8</tt:SampleRate></%s>",
        tag, name, qname, name, qname, tag);
}

static bool append_profile(xml_buf *b, const v380_camera *cam, size_t qi)
{
    if (!V380_ASSERT((b != NULL) && (cam != NULL) && (cam->cfg != NULL)) ||
        !V380_ASSERT(qi < V380_STREAM_COUNT)) {
        return false;
    }
    const v380_camera_stream *st = &cam->streams[qi];
    const char *name = cam->cfg->name;
    const char *q = v380_stream_name((v380_stream_kind)qi);
    uint32_t w = stream_width(st, qi);
    uint32_t h = stream_height(st, qi);
    unsigned fps = (st->fps > 0u) ? (unsigned)st->fps : 20u;
    bool ok = xbuf_printf(
        b,
        "<trt:Profiles token=\"%s_%s\" fixed=\"true\">"
        "<tt:Name>%s_%s</tt:Name>"
        "<tt:VideoSourceConfiguration token=\"vsc_%s\">"
        "<tt:Name>vsc_%s</tt:Name><tt:UseCount>1</tt:UseCount>"
        "<tt:SourceToken>vs_%s</tt:SourceToken>"
        "<tt:Bounds x=\"0\" y=\"0\" width=\"%u\" height=\"%u\"/>"
        "</tt:VideoSourceConfiguration>"
        "<tt:VideoEncoderConfiguration token=\"vec_%s_%s\">"
        "<tt:Name>vec_%s_%s</tt:Name><tt:UseCount>1</tt:UseCount>"
        "<tt:Encoding>H264</tt:Encoding>"
        "<tt:Resolution><tt:Width>%u</tt:Width><tt:Height>%u</tt:Height>"
        "</tt:Resolution>"
        "<tt:RateControl><tt:FrameRateLimit>%u</tt:FrameRateLimit>"
        "<tt:EncodingInterval>1</tt:EncodingInterval>"
        "<tt:BitrateLimit>2048</tt:BitrateLimit></tt:RateControl>"
        "<tt:H264><tt:GovLength>20</tt:GovLength>"
        "<tt:H264Profile>Baseline</tt:H264Profile></tt:H264>"
        "</tt:VideoEncoderConfiguration>",
        name, q, name, q, name, name, name, w, h, name, q, name, q, w, h, fps);
    if (ok && stream_has_audio(cam, qi)) {
        ok = xbuf_printf(
                 b,
                 "<tt:AudioSourceConfiguration token=\"asc_%s\">"
                 "<tt:Name>asc_%s</tt:Name><tt:UseCount>1</tt:UseCount>"
                 "<tt:SourceToken>as_%s</tt:SourceToken>"
                 "</tt:AudioSourceConfiguration>",
                 name, name, name) &&
             append_audio_encoder_cfg(b, "tt:AudioEncoderConfiguration", name,
                                      q);
    }
    if (ok && cam->ptz_cap) {
        ok = xbuf_printf(
            b,
            "<tt:PTZConfiguration token=\"ptzc_%s\">"
            "<tt:Name>ptzc_%s</tt:Name><tt:UseCount>1</tt:UseCount>"
            "<tt:NodeToken>ptzn_%s</tt:NodeToken>"
            "<tt:DefaultPTZTimeout>PT0.5S</tt:DefaultPTZTimeout>"
            "</tt:PTZConfiguration>",
            name, name, name);
    }
    return ok && xbuf_printf(b, "</trt:Profiles>");
}

static bool do_get_profiles(const v380_onvif_ctx *ctx, xml_buf *b)
{
    if (!V380_ASSERT(ctx != NULL) || !V380_ASSERT(b != NULL)) {
        return false;
    }
    bool ok = xbuf_printf(b, "<trt:GetProfilesResponse>");
    for (size_t i = 0u; ok && (i < ctx->cam_count); i++) {
        for (size_t qi = 0u; ok && (qi < V380_STREAM_COUNT); qi++) {
            if (ctx->cams[i].streams[qi].configured) {
                ok = append_profile(b, &ctx->cams[i], qi);
            }
        }
    }
    return ok && xbuf_printf(b, "</trt:GetProfilesResponse>");
}

static bool do_get_video_sources(const v380_onvif_ctx *ctx, xml_buf *b)
{
    if (!V380_ASSERT(ctx != NULL) || !V380_ASSERT(b != NULL)) {
        return false;
    }
    bool ok = xbuf_printf(b, "<trt:GetVideoSourcesResponse>");
    for (size_t i = 0u; ok && (i < ctx->cam_count); i++) {
        const v380_camera *cam = &ctx->cams[i];
        size_t qi = cam->streams[V380_STREAM_HD].configured
                        ? (size_t)V380_STREAM_HD
                        : (size_t)V380_STREAM_SD;
        const v380_camera_stream *st = &cam->streams[qi];
        ok = xbuf_printf(
            b,
            "<trt:VideoSources token=\"vs_%s\">"
            "<tt:Framerate>%u</tt:Framerate>"
            "<tt:Resolution><tt:Width>%u</tt:Width><tt:Height>%u</tt:Height>"
            "</tt:Resolution></trt:VideoSources>",
            cam->cfg->name, (st->fps > 0u) ? (unsigned)st->fps : 20u,
            stream_width(st, qi), stream_height(st, qi));
    }
    return ok && xbuf_printf(b, "</trt:GetVideoSourcesResponse>");
}

static bool do_get_audio_sources(const v380_onvif_ctx *ctx, xml_buf *b)
{
    if (!V380_ASSERT(ctx != NULL) || !V380_ASSERT(b != NULL)) {
        return false;
    }
    bool ok = xbuf_printf(b, "<trt:GetAudioSourcesResponse>");
    for (size_t i = 0u; ok && (i < ctx->cam_count); i++) {
        const v380_camera *cam = &ctx->cams[i];
        if (!camera_has_audio(cam)) {
            continue;
        }
        ok = xbuf_printf(
            b,
            "<trt:AudioSources token=\"as_%s\"><tt:Channels>1</tt:Channels>"
            "</trt:AudioSources>",
            cam->cfg->name);
    }
    return ok && xbuf_printf(b, "</trt:GetAudioSourcesResponse>");
}

static bool do_get_audio_encoder_cfgs(const v380_onvif_ctx *ctx, xml_buf *b)
{
    if (!V380_ASSERT(ctx != NULL) || !V380_ASSERT(b != NULL)) {
        return false;
    }
    bool ok = xbuf_printf(b, "<trt:GetAudioEncoderConfigurationsResponse>");
    for (size_t i = 0u; ok && (i < ctx->cam_count); i++) {
        for (size_t qi = 0u; ok && (qi < V380_STREAM_COUNT); qi++) {
            if (stream_has_audio(&ctx->cams[i], qi)) {
                ok = append_audio_encoder_cfg(
                    b, "trt:Configurations", ctx->cams[i].cfg->name,
                    v380_stream_name((v380_stream_kind)qi));
            }
        }
    }
    return ok &&
           xbuf_printf(b, "</trt:GetAudioEncoderConfigurationsResponse>");
}

static bool do_get_audio_encoder_cfg(const v380_onvif_ctx *ctx,
                                     const soap_req *req, xml_buf *b,
                                     bool *not_found)
{
    if (!V380_ASSERT((ctx != NULL) && (req != NULL) && (b != NULL) &&
                     (not_found != NULL))) {
        return false;
    }
    *not_found = false;
    if (strncmp(req->config_token, "aec_", 4u) != 0) {
        *not_found = true;
        return false;
    }
    uint32_t cam = 0u;
    v380_stream_kind qi = V380_STREAM_SD;
    if (!find_profile(ctx, req->config_token + 4, &cam, &qi) ||
        !stream_has_audio(&ctx->cams[cam], (size_t)qi)) {
        *not_found = true;
        return false;
    }
    return xbuf_printf(b, "<trt:GetAudioEncoderConfigurationResponse>") &&
           append_audio_encoder_cfg(b, "trt:Configuration",
                                    ctx->cams[cam].cfg->name,
                                    v380_stream_name(qi)) &&
           xbuf_printf(b, "</trt:GetAudioEncoderConfigurationResponse>");
}

static bool do_get_audio_encoder_opts(xml_buf *b)
{
    if (!V380_ASSERT(b != NULL)) {
        return false;
    }
    return xbuf_printf(
        b,
        "<trt:GetAudioEncoderConfigurationOptionsResponse><trt:Options>"
        "<tt:Options><tt:Encoding>G711</tt:Encoding>"
        "<tt:BitrateList><tt:Items>64</tt:Items></tt:BitrateList>"
        "<tt:SampleRateList><tt:Items>8</tt:Items></tt:SampleRateList>"
        "</tt:Options></trt:Options>"
        "</trt:GetAudioEncoderConfigurationOptionsResponse>");
}

static bool do_get_stream_uri(const v380_onvif_ctx *ctx, const soap_req *req,
                              xml_buf *b, bool *not_found)
{
    if (!V380_ASSERT((ctx != NULL) && (req != NULL) && (b != NULL) &&
                     (not_found != NULL))) {
        return false;
    }
    *not_found = false;
    uint32_t cam = 0u;
    v380_stream_kind qi = V380_STREAM_SD;
    if (!find_profile(ctx, req->profile_token, &cam, &qi)) {
        *not_found = true;
        return false;
    }
    return xbuf_printf(
        b,
        "<trt:GetStreamUriResponse><trt:MediaUri>"
        "<tt:Uri>rtsp://%s:%u/cam/%s/%s</tt:Uri>"
        "<tt:InvalidAfterConnect>false</tt:InvalidAfterConnect>"
        "<tt:InvalidAfterReboot>false</tt:InvalidAfterReboot>"
        "<tt:Timeout>PT60S</tt:Timeout>"
        "</trt:MediaUri></trt:GetStreamUriResponse>",
        ctx->host, (unsigned)ctx->rtsp_port, ctx->cams[cam].cfg->name,
        v380_stream_name(qi));
}

/* --- PTZ service handlers ------------------------------------------------- */

static bool do_get_nodes(const v380_onvif_ctx *ctx, xml_buf *b)
{
    if (!V380_ASSERT(ctx != NULL) || !V380_ASSERT(b != NULL)) {
        return false;
    }
    bool ok = xbuf_printf(b, "<tptz:GetNodesResponse>");
    for (size_t i = 0u; ok && (i < ctx->cam_count); i++) {
        if (!ctx->cams[i].ptz_cap) {
            continue;
        }
        const char *name = ctx->cams[i].cfg->name;
        ok = xbuf_printf(
            b,
            "<tptz:PTZNode token=\"ptzn_%s\" FixedHomePosition=\"false\">"
            "<tt:Name>ptzn_%s</tt:Name>"
            "<tt:SupportedPTZSpaces>"
            "<tt:ContinuousPanTiltVelocitySpace>"
            "<tt:URI>http://www.onvif.org/ver10/tptz/PanTiltSpaces/"
            "VelocityGenericSpace</tt:URI>"
            "<tt:XRange><tt:Min>-1.0</tt:Min><tt:Max>1.0</tt:Max></tt:XRange>"
            "<tt:YRange><tt:Min>-1.0</tt:Min><tt:Max>1.0</tt:Max></tt:YRange>"
            "</tt:ContinuousPanTiltVelocitySpace>"
            "</tt:SupportedPTZSpaces>"
            "<tt:MaximumNumberOfPresets>0</tt:MaximumNumberOfPresets>"
            "<tt:HomeSupported>false</tt:HomeSupported></tptz:PTZNode>",
            name, name);
    }
    return ok && xbuf_printf(b, "</tptz:GetNodesResponse>");
}

static bool do_get_ptz_configs(const v380_onvif_ctx *ctx, xml_buf *b)
{
    if (!V380_ASSERT(ctx != NULL) || !V380_ASSERT(b != NULL)) {
        return false;
    }
    bool ok = xbuf_printf(b, "<tptz:GetConfigurationsResponse>");
    for (size_t i = 0u; ok && (i < ctx->cam_count); i++) {
        if (!ctx->cams[i].ptz_cap) {
            continue;
        }
        const char *name = ctx->cams[i].cfg->name;
        ok = xbuf_printf(
            b,
            "<tptz:PTZConfiguration token=\"ptzc_%s\">"
            "<tt:Name>ptzc_%s</tt:Name><tt:UseCount>1</tt:UseCount>"
            "<tt:NodeToken>ptzn_%s</tt:NodeToken>"
            "<tt:DefaultContinuousPanTiltVelocitySpace>"
            "http://www.onvif.org/ver10/tptz/PanTiltSpaces/"
            "VelocityGenericSpace</tt:DefaultContinuousPanTiltVelocitySpace>"
            "<tt:DefaultPTZTimeout>PT0.5S</tt:DefaultPTZTimeout>"
            "</tptz:PTZConfiguration>",
            name, name, name);
    }
    return ok && xbuf_printf(b, "</tptz:GetConfigurationsResponse>");
}

static bool do_get_ptz_opts(xml_buf *b)
{
    if (!V380_ASSERT(b != NULL)) {
        return false;
    }
    return xbuf_printf(
        b,
        "<tptz:GetConfigurationOptionsResponse><tptz:PTZConfigurationOptions>"
        "<tt:Spaces><tt:ContinuousPanTiltVelocitySpace>"
        "<tt:URI>http://www.onvif.org/ver10/tptz/PanTiltSpaces/"
        "VelocityGenericSpace</tt:URI>"
        "<tt:XRange><tt:Min>-1.0</tt:Min><tt:Max>1.0</tt:Max></tt:XRange>"
        "<tt:YRange><tt:Min>-1.0</tt:Min><tt:Max>1.0</tt:Max></tt:YRange>"
        "</tt:ContinuousPanTiltVelocitySpace></tt:Spaces>"
        "<tt:PTZTimeout><tt:Min>PT0.1S</tt:Min><tt:Max>PT5S</tt:Max>"
        "</tt:PTZTimeout></tptz:PTZConfigurationOptions>"
        "</tptz:GetConfigurationOptionsResponse>");
}

/* Maps a v380_ptz_err failure onto an HTTP status and SOAP 1.2 Fault. */
static bool ptz_error_fault(v380_ptz_err err, char *out, size_t out_cap,
                            size_t *out_len, unsigned *http_status)
{
    if (!V380_ASSERT((out != NULL) && (out_len != NULL) &&
                     (http_status != NULL))) {
        return false;
    }
    if (err == V380_PTZ_E_NO_STREAM) {
        return write_fault(out, out_cap, out_len, http_status, 503u, "Receiver",
                           "StreamNotActive",
                           "PTZ requires an active camera stream");
    }
    if ((err == V380_PTZ_E_RATE_LIMIT) || (err == V380_PTZ_E_QUEUE_FULL)) {
        return write_fault(out, out_cap, out_len, http_status, 429u, "Receiver",
                           "RateLimited", "PTZ rate limit or queue exceeded");
    }
    if (err == V380_PTZ_E_UNSUPPORTED) {
        return write_fault(out, out_cap, out_len, http_status, 400u, "Sender",
                           "ActionNotSupported",
                           "camera does not advertise PTZ capability");
    }
    return write_fault(out, out_cap, out_len, http_status, 400u, "Sender",
                       "InvalidArgVal", "invalid PTZ request");
}

static bool handle_ptz_action(const v380_onvif_ctx *ctx, const soap_req *req,
                              xml_buf *b, char *out, size_t out_cap,
                              size_t *out_len, unsigned *http_status,
                              bool *faulted)
{
    if (!V380_ASSERT(ctx != NULL) || !V380_ASSERT(req != NULL) ||
        !V380_ASSERT(b != NULL) || !V380_ASSERT(faulted != NULL)) {
        return false;
    }
    *faulted = false;
    uint32_t cam = 0u;
    v380_stream_kind qi = V380_STREAM_SD;
    if (!find_profile(ctx, req->profile_token, &cam, &qi)) {
        *faulted = true;
        return write_fault(out, out_cap, out_len, http_status, 400u, "Sender",
                           "NoProfile", "unknown ProfileToken");
    }
    if (ctx->cams[cam].caps_known && !ctx->cams[cam].ptz_cap) {
        *faulted = true;
        return ptz_error_fault(V380_PTZ_E_UNSUPPORTED, out, out_cap, out_len,
                               http_status);
    }
    if (strcmp(req->action, "GetStatus") == 0) {
        const char *st = ctx->cams[cam].ptz.moving ? "MOVING" : "IDLE";
        return xbuf_printf(
            b,
            "<tptz:GetStatusResponse><tptz:PTZStatus>"
            "<tt:MoveStatus><tt:PanTilt>%s</tt:PanTilt></tt:MoveStatus>"
            "</tptz:PTZStatus></tptz:GetStatusResponse>",
            st);
    }
    if (strcmp(req->action, "Stop") == 0) {
        v380_ptz_err prc = v380_service_ptz_stop(cam);
        if (prc != V380_PTZ_OK) {
            *faulted = true;
            return ptz_error_fault(prc, out, out_cap, out_len, http_status);
        }
        return xbuf_printf(b, "<tptz:StopResponse/>");
    }
    if (!req->has_pantilt || req->bad_pantilt) {
        *faulted = true;
        return write_fault(out, out_cap, out_len, http_status, 400u, "Sender",
                           "InvalidArgVal",
                           "ContinuousMove requires valid PanTilt x/y");
    }
    uint32_t stop_ms = V380_PTZ_STOP_DEFAULT_MS;
    if ((req->timeout_str[0] != '\0') &&
        !parse_iso_timeout(req->timeout_str, &stop_ms)) {
        *faulted = true;
        return write_fault(out, out_cap, out_len, http_status, 400u, "Sender",
                           "InvalidArgVal", "invalid PTZ Timeout");
    }
    v380_ptz_cmd cmd = v380_ptz_from_velocity(req->pan_x, req->tilt_y);
    v380_ptz_err prc = v380_service_ptz_move(cam, cmd, stop_ms);
    if (prc != V380_PTZ_OK) {
        *faulted = true;
        return ptz_error_fault(prc, out, out_cap, out_len, http_status);
    }
    return xbuf_printf(b, "<tptz:ContinuousMoveResponse/>");
}

/* Dispatches Device actions; sets *matched=false if not one of them. */
static bool dispatch_device(const v380_onvif_ctx *ctx, const soap_req *req,
                            xml_buf *b, bool *matched)
{
    if (!V380_ASSERT(ctx != NULL) || !V380_ASSERT(req != NULL) ||
        !V380_ASSERT(b != NULL) || !V380_ASSERT(matched != NULL)) {
        return false;
    }
    *matched = true;
    if (strcmp(req->action, "GetDeviceInformation") == 0) {
        return do_get_device_info(ctx, b);
    }
    if (strcmp(req->action, "GetCapabilities") == 0) {
        return do_get_capabilities(ctx, b);
    }
    if (strcmp(req->action, "GetServices") == 0) {
        return do_get_services(ctx, b);
    }
    if (strcmp(req->action, "GetSystemDateAndTime") == 0) {
        return do_get_datetime(b);
    }
    *matched = false;
    return false;
}

/* Dispatches Media actions; sets *matched=false if not one of them and
 * *not_found=true when an action names an unknown token. */
static bool dispatch_media(const v380_onvif_ctx *ctx, const soap_req *req,
                           xml_buf *b, bool *matched, bool *not_found)
{
    if (!V380_ASSERT(ctx != NULL) || !V380_ASSERT(req != NULL) ||
        !V380_ASSERT(b != NULL) || !V380_ASSERT(matched != NULL) ||
        !V380_ASSERT(not_found != NULL)) {
        return false;
    }
    *matched = true;
    *not_found = false;
    if (strcmp(req->action, "GetProfiles") == 0) {
        return do_get_profiles(ctx, b);
    }
    if (strcmp(req->action, "GetVideoSources") == 0) {
        return do_get_video_sources(ctx, b);
    }
    if (strcmp(req->action, "GetAudioSources") == 0) {
        return do_get_audio_sources(ctx, b);
    }
    if (strcmp(req->action, "GetAudioEncoderConfigurations") == 0) {
        return do_get_audio_encoder_cfgs(ctx, b);
    }
    if (strcmp(req->action, "GetAudioEncoderConfiguration") == 0) {
        return do_get_audio_encoder_cfg(ctx, req, b, not_found);
    }
    if (strcmp(req->action, "GetAudioEncoderConfigurationOptions") == 0) {
        return do_get_audio_encoder_opts(b);
    }
    if (strcmp(req->action, "GetStreamUri") == 0) {
        return do_get_stream_uri(ctx, req, b, not_found);
    }
    *matched = false;
    return false;
}

/* Dispatches PTZ actions; sets *matched=false if req->action is unknown. */
static bool dispatch_ptz(const v380_onvif_ctx *ctx, const soap_req *req,
                         xml_buf *b, char *out, size_t out_cap, size_t *out_len,
                         unsigned *http_status, bool *matched, bool *faulted)
{
    if (!V380_ASSERT(ctx != NULL) || !V380_ASSERT(req != NULL) ||
        !V380_ASSERT(b != NULL) || !V380_ASSERT(matched != NULL) ||
        !V380_ASSERT(faulted != NULL)) {
        return false;
    }
    *matched = true;
    *faulted = false;
    if (strcmp(req->action, "GetNodes") == 0) {
        return do_get_nodes(ctx, b);
    }
    if (strcmp(req->action, "GetConfigurations") == 0) {
        return do_get_ptz_configs(ctx, b);
    }
    if (strcmp(req->action, "GetConfigurationOptions") == 0) {
        return do_get_ptz_opts(b);
    }
    if ((strcmp(req->action, "ContinuousMove") == 0) ||
        (strcmp(req->action, "Stop") == 0) ||
        (strcmp(req->action, "GetStatus") == 0)) {
        return handle_ptz_action(ctx, req, b, out, out_cap, out_len,
                                 http_status, faulted);
    }
    *matched = false;
    return false;
}

/* Formats a URL host: IPv6 literals are bracketed, other hosts unchanged. */
static bool url_host(const char *host, char *buf, size_t cap)
{
    if (!V380_ASSERT(host != NULL) || !V380_ASSERT(buf != NULL) ||
        !V380_ASSERT(cap > 0u)) {
        return false;
    }
    int n = 0;
    if ((strchr(host, ':') != NULL) && (host[0] != '[')) {
        n = snprintf(buf, cap, "[%s]", host);
    } else {
        n = snprintf(buf, cap, "%s", host);
    }
    return V380_ASSERT((n > 0) && ((size_t)n < cap));
}

/* Copies ctx into local with its host formatted for URLs. */
static bool url_ctx(const v380_onvif_ctx *ctx, v380_onvif_ctx *local,
                    char *host_buf, size_t cap)
{
    if (!V380_ASSERT(ctx != NULL) || !V380_ASSERT(local != NULL) ||
        !V380_ASSERT(host_buf != NULL) || !V380_ASSERT(cap > 0u)) {
        return false;
    }
    if (!url_host(ctx->host, host_buf, cap)) {
        return false;
    }
    *local = *ctx;
    local->host = host_buf;
    return true;
}

bool v380_onvif_handle(const v380_onvif_ctx *ctx, const char *xml,
                       size_t xml_len, char *out, size_t out_cap,
                       size_t *out_len, unsigned *http_status)
{
    if (!V380_ASSERT((ctx != NULL) && (out != NULL) && (out_len != NULL) &&
                     (http_status != NULL) && (ctx->host != NULL)) ||
        !V380_ASSERT((xml != NULL) || (xml_len == 0u)) ||
        !V380_ASSERT((ctx->service == V380_ONVIF_DEVICE) ||
                     (ctx->service == V380_ONVIF_MEDIA) ||
                     (ctx->service == V380_ONVIF_PTZ))) {
        return false;
    }
    v380_onvif_ctx local;
    char host_buf[96];
    if (!url_ctx(ctx, &local, host_buf, sizeof(host_buf))) {
        return false;
    }
    ctx = &local;
    soap_req req;
    v380_xml_err xrc = parse_soap(xml, xml_len, &req);
    if (xrc != V380_XML_OK) {
        const char *msg = (xrc == V380_XML_E_DTD) ? "XML DTD forbidden"
                          : (xrc == V380_XML_E_LIMIT) ? "XML limit exceeded"
                                                      : "malformed SOAP XML";
        return write_fault(out, out_cap, out_len, http_status, 400u, "Sender",
                           "WellFormed", msg);
    }
    xml_buf b = {out, out_cap, 0u, false};
    bool ok = xbuf_printf(&b, "%s", SOAP_NS_HEAD);
    bool matched = false, not_found = false, faulted = false;
    if (ok) {
        if (ctx->service == V380_ONVIF_DEVICE) {
            ok = dispatch_device(ctx, &req, &b, &matched);
        } else if (ctx->service == V380_ONVIF_MEDIA) {
            ok = dispatch_media(ctx, &req, &b, &matched, &not_found);
        } else {
            ok = dispatch_ptz(ctx, &req, &b, out, out_cap, out_len, http_status,
                              &matched, &faulted);
        }
    }
    if (faulted) {
        return ok;
    }
    if (not_found) {
        return write_fault(out, out_cap, out_len, http_status, 400u, "Sender",
                           "InvalidArgVal", "unknown ONVIF token");
    }
    if (!matched) {
        return write_fault(out, out_cap, out_len, http_status, 400u, "Sender",
                           "ActionNotSupported", "unsupported ONVIF action");
    }
    if (!ok || !xbuf_printf(&b, "%s", SOAP_NS_TAIL)) {
        return write_fault(out, out_cap, out_len, http_status, 500u, "Receiver",
                           "OutOfMemory", "response buffer exceeded");
    }
    *out_len = b.len;
    *http_status = 200u;
    return true;
}
