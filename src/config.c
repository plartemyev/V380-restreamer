/* SPDX-License-Identifier: GPL-2.0-only */

/* Strict INI-subset configuration parser (PLAN.md section 13.1, normative
 * format; user-facing documentation in docs/CONFIGURATION.md).
 *
 * All parsing works on fixed-size stack buffers; there is no dynamic
 * allocation anywhere in this file (rule 3, section 16.1). Every loop is
 * bounded by a buffer size or an explicit cap (rule 2). Message strings use
 * precision-limited %s conversions so they cannot overflow their buffers.
 * Every static helper validates its parameters with V380_ASSERT (rule 5) and
 * uses single-level pointers only (rule 9); spans are passed by value. */

#include "v380/config.h"
#include "v380/assert.h"
#include "v380/crypto.h"

#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#define V380_CONFIG_LINE_MAX 1024
#define V380_CONFIG_MAX_LINES 4096
#define V380_CONFIG_TOKEN_MAX 16 /* decimal literals up to 15 digits */
#define V380_CONFIG_MSG_MAX 256
#define V380_CONFIG_PATH_QUOTE 200
/* Holds a full password plus a CRLF terminator and one extra byte used to
 * detect oversized input without truncation. */
#define V380_CONFIG_PASSWORD_READ_MAX (V380_CONFIG_PASSWORD_MAX + 4)

typedef struct {
    const char *s;
    size_t n;
} span;

typedef struct {
    const char *path;
    char *err;
    size_t errlen;
    v380_config *cfg;
    v380_camera_config *cam; /* current camera section, NULL otherwise */
    bool in_server;
    bool seen_server;
    bool set_bind;
    bool set_http_bind;
    bool set_rtsp_port;
    bool set_http_port;
    bool set_log_level;
    bool set_stream_mode;
    bool set_auth_user;
    bool set_auth_password_file;
    bool cam_set_id;
    bool cam_set_ip;
    bool cam_set_port;
    bool cam_set_username;
    bool cam_set_password_file;
    bool cam_set_streams;
    bool cam_set_audio;
    bool cam_set_ptz_step;
    bool mem_mode;
    const char *pw_buf;
    size_t pw_len;
} parser_ctx;

typedef enum {
    V380_LSTAT_OK = 0,
    V380_LSTAT_EOF,
    V380_LSTAT_LONG,
    V380_LSTAT_NUL,
    V380_LSTAT_IO
} line_status;

const char *v380_config_errstr(v380_config_err err)
{
    static const char *const names[] = {
        "ok",
        "cannot open file",
        "read error",
        "syntax error",
        "unknown section",
        "unknown key",
        "duplicate entry",
        "invalid value",
        "missing required field",
        "limit exceeded",
        "password file error",
    };
    if (!V380_ASSERT((err >= V380_CONFIG_OK) &&
                     (err <= V380_CONFIG_E_PASSWORD))) {
        return "invalid error code";
    }
    return names[(size_t)err];
}

const char *v380_stream_name(v380_stream_kind kind)
{
    static const char *const names[] = { "sd", "hd" };
    if (!V380_ASSERT((kind >= V380_STREAM_SD) && (kind < V380_STREAM_COUNT))) {
        return "?";
    }
    return names[(size_t)kind];
}

void v380_config_zero(v380_config *cfg)
{
    if (!V380_ASSERT(cfg != NULL)) {
        return;
    }
    v380_crypto_zero(cfg, sizeof(*cfg));
}

static bool c_is_ws(char c)
{
    return (c == ' ') || (c == '\t');
}

static bool c_is_digit(char c)
{
    return (c >= '0') && (c <= '9');
}

static bool c_is_alnum(char c)
{
    return ((c >= '0') && (c <= '9')) || ((c >= 'A') && (c <= 'Z')) ||
           ((c >= 'a') && (c <= 'z'));
}

/* Trims ASCII blanks from both ends. The span is passed by value so no
 * pointer-to-pointer appears in the service code (rule 9). */
static span trim_span(span in)
{
    if (!V380_ASSERT((in.s != NULL) || (in.n == 0))) {
        return (span){ .s = NULL, .n = 0 };
    }
    const char *s = in.s;
    size_t n = in.n;
    while ((n > 0) && c_is_ws(s[0])) {
        s++;
        n--;
    }
    while ((n > 0) && c_is_ws(s[n - 1])) {
        n--;
    }
    return (span){ .s = s, .n = n };
}

static bool span_is(const char *s, size_t n, const char *text)
{
    if (!V380_ASSERT(s != NULL) || !V380_ASSERT(text != NULL)) {
        return false;
    }
    size_t tlen = strlen(text);
    return (n == tlen) && (memcmp(s, text, n) == 0);
}

static void set_err(parser_ctx *p, unsigned line, const char *msg)
{
    if (!V380_ASSERT(p != NULL) || !V380_ASSERT(p->path != NULL) ||
        !V380_ASSERT(msg != NULL)) {
        return;
    }
    if ((p->err == NULL) || (p->errlen == 0)) {
        return;
    }
    int plen = (int)strnlen(p->path, V380_CONFIG_PATH_QUOTE);
    if (line > 0) {
        (void)snprintf(p->err, p->errlen, "%.*s:%u: %.128s", plen, p->path,
                       line, msg);
    } else {
        (void)snprintf(p->err, p->errlen, "%.*s: %.128s", plen, p->path, msg);
    }
}

static void set_err_named(parser_ctx *p, unsigned line, const char *label,
                          const char *msg)
{
    if (!V380_ASSERT(p != NULL) || !V380_ASSERT(label != NULL) ||
        !V380_ASSERT(msg != NULL)) {
        return;
    }
    char full[V380_CONFIG_MSG_MAX];
    (void)snprintf(full, sizeof(full), "%s: %s", label, msg);
    set_err(p, line, full);
}

static void set_err_tok(parser_ctx *p, unsigned line, const char *what,
                        const char *s, size_t n)
{
    if (!V380_ASSERT(p != NULL) || !V380_ASSERT(what != NULL) ||
        !V380_ASSERT(s != NULL)) {
        return;
    }
    char msg[V380_CONFIG_MSG_MAX];
    (void)snprintf(msg, sizeof(msg), "%.48s '%.*s'", what, (int)n, s);
    set_err(p, line, msg);
}

/* Parses an unsigned decimal literal with explicit range checks; no value
 * can overflow because tokens longer than 15 digits are rejected first. */
static bool parse_u32_span(const char *s, size_t n, uint32_t lo, uint32_t hi,
                           uint32_t *out)
{
    if (!V380_ASSERT(s != NULL) || !V380_ASSERT(out != NULL) ||
        !V380_ASSERT(lo <= hi)) {
        return false;
    }
    char buf[V380_CONFIG_TOKEN_MAX];
    if ((n == 0) || (n >= sizeof(buf))) {
        return false;
    }
    for (size_t i = 0; i < n; i++) {
        if (!c_is_digit(s[i])) {
            return false;
        }
        buf[i] = s[i];
    }
    buf[n] = '\0';
    errno = 0;
    unsigned long v = strtoul(buf, NULL, 10);
    if ((errno != 0) || (v < (unsigned long)lo) || (v > (unsigned long)hi)) {
        return false;
    }
    *out = (uint32_t)v;
    return true;
}

static bool parse_ipv4_span(const char *s, size_t n, uint32_t *net_out,
                            char *str_out, size_t str_cap)
{
    if (!V380_ASSERT(s != NULL) || !V380_ASSERT(net_out != NULL) ||
        !V380_ASSERT((str_out == NULL) || (str_cap > 0))) {
        return false;
    }
    if ((str_out != NULL) && (str_cap <= n)) {
        return false; /* fail closed rather than silently omit the text */
    }
    char buf[INET_ADDRSTRLEN];
    if ((n == 0) || (n >= sizeof(buf))) {
        return false;
    }
    (void)memcpy(buf, s, n);
    buf[n] = '\0';
    struct in_addr addr;
    if (inet_pton(AF_INET, buf, &addr) != 1) {
        return false;
    }
    *net_out = (uint32_t)addr.s_addr;
    if (str_out != NULL) {
        (void)memcpy(str_out, s, n);
        str_out[n] = '\0';
    }
    return true;
}

/* Parses an IPv4 or IPv6 literal for a listener address. The original text
 * is kept (bounded by str_cap) for logs and the startup summary. */
static bool parse_ip_span(const char *s, size_t n, v380_ip_addr *addr_out,
                          char *str_out, size_t str_cap)
{
    if (!V380_ASSERT(s != NULL) || !V380_ASSERT(addr_out != NULL) ||
        !V380_ASSERT((str_out == NULL) || (str_cap > 0))) {
        return false;
    }
    if ((str_out != NULL) && (str_cap <= n)) {
        return false; /* fail closed rather than silently omit the text */
    }
    v380_ip_addr addr;
    if (!v380_net_ip_parse(s, n, &addr)) {
        return false;
    }
    *addr_out = addr;
    if (str_out != NULL) {
        (void)memcpy(str_out, s, n);
        str_out[n] = '\0';
    }
    return true;
}

static bool valid_camera_name(const char *s, size_t n)
{
    if (!V380_ASSERT(s != NULL) || !V380_ASSERT(n > 0)) {
        return false;
    }
    if (!c_is_alnum(s[0])) {
        return false;
    }
    for (size_t i = 1; i < n; i++) {
        if (!c_is_alnum(s[i]) && (s[i] != '_') && (s[i] != '-')) {
            return false;
        }
    }
    return true;
}

static v380_config_err parse_streams(parser_ctx *p, const char *s, size_t n,
                                     unsigned line)
{
    if (!V380_ASSERT(p != NULL) || !V380_ASSERT(s != NULL) ||
        !V380_ASSERT(line > 0) || !V380_ASSERT(p->cam != NULL)) {
        return V380_CONFIG_E_SYNTAX;
    }
    if ((n > 0) && (s[n - 1] == ',')) {
        set_err(p, line, "streams: trailing comma");
        return V380_CONFIG_E_VALUE;
    }
    size_t i = 0;
    while (i < n) {
        const char *tok = s + i;
        size_t tlen = 0;
        while ((i < n) && (s[i] != ',')) {
            i++;
            tlen++;
        }
        if (i < n) {
            i++; /* skip the comma */
        }
        span entry = trim_span((span){ .s = tok, .n = tlen });
        if (entry.n == 0) {
            set_err(p, line, "streams: empty entry");
            return V380_CONFIG_E_VALUE;
        }
        v380_stream_kind kind;
        if (span_is(entry.s, entry.n, "sd")) {
            kind = V380_STREAM_SD;
        } else if (span_is(entry.s, entry.n, "hd")) {
            kind = V380_STREAM_HD;
        } else {
            set_err_tok(p, line, "streams: unknown stream", entry.s, entry.n);
            return V380_CONFIG_E_VALUE;
        }
        if (p->cam->has_stream[kind]) {
            set_err_tok(p, line, "streams: duplicate stream", entry.s,
                        entry.n);
            return V380_CONFIG_E_DUPLICATE;
        }
        p->cam->has_stream[kind] = true;
    }
    if (!p->cam->has_stream[V380_STREAM_SD] &&
        !p->cam->has_stream[V380_STREAM_HD]) {
        set_err(p, line, "streams: must list at least one of sd,hd");
        return V380_CONFIG_E_VALUE;
    }
    return V380_CONFIG_OK;
}

static void close_best_effort(int fd)
{
    if (!V380_ASSERT(fd >= 0)) {
        return;
    }
    /* No recovery path exists: the config load has already failed or the
     * descriptor content has been fully consumed. close() cannot meaningfully
     * be retried here. */
    (void)close(fd);
}

static int open_password_file(parser_ctx *p, const char *pbuf, unsigned line,
                              const char *label)
{
    if (!V380_ASSERT(p != NULL) || !V380_ASSERT(pbuf != NULL) ||
        !V380_ASSERT(line > 0) || !V380_ASSERT(label != NULL)) {
        return -1;
    }
    /* O_NONBLOCK makes a FIFO path return immediately; the fstat check below
     * then rejects it instead of blocking the service during validation. */
    int fd = open(pbuf, O_RDONLY | O_CLOEXEC | O_NONBLOCK);
    if (fd < 0) {
        char msg[V380_CONFIG_MSG_MAX];
        (void)snprintf(msg, sizeof(msg), "cannot open %s '%.*s': %s", label,
                       (int)strnlen(pbuf, V380_CONFIG_PATH_QUOTE), pbuf,
                       strerror(errno));
        set_err(p, line, msg);
        return -1;
    }
    struct stat st;
    if (fstat(fd, &st) != 0) {
        close_best_effort(fd);
        set_err_named(p, line, label, "cannot stat");
        return -1;
    }
    if (!S_ISREG(st.st_mode)) {
        close_best_effort(fd);
        set_err_named(p, line, label, "not a regular file");
        return -1;
    }
    if ((st.st_mode & 0077U) != 0) {
        close_best_effort(fd);
        set_err_named(p, line, label,
                      "permissions too open (use 0600 or 0400)");
        return -1;
    }
    return fd;
}

/* Validates the buffered password-file content and copies the trimmed
 * password into out. The caller owns the (secret) input buffer and wipes it. */
static v380_config_err decode_password(parser_ctx *p, const char *data,
                                       size_t total, unsigned line,
                                       const char *label, char *out,
                                       size_t out_cap, size_t *out_len)
{
    if (!V380_ASSERT(p != NULL) || !V380_ASSERT(data != NULL) ||
        !V380_ASSERT(label != NULL) || !V380_ASSERT(out != NULL) ||
        !V380_ASSERT(out_cap > 0) || !V380_ASSERT(out_len != NULL)) {
        return V380_CONFIG_E_PASSWORD;
    }
    if (total >= V380_CONFIG_PASSWORD_READ_MAX) {
        set_err_named(p, line, label, "content longer than 48 bytes");
        return V380_CONFIG_E_PASSWORD;
    }
    if (memchr(data, '\0', total) != NULL) {
        set_err_named(p, line, label, "NUL byte in content");
        return V380_CONFIG_E_PASSWORD;
    }
    const char *nl = memchr(data, '\n', total);
    size_t plen;
    if (nl != NULL) {
        if (((size_t)(nl - data) + 1) != total) {
            set_err_named(p, line, label, "must contain exactly one line");
            return V380_CONFIG_E_PASSWORD;
        }
        plen = (size_t)(nl - data);
    } else {
        plen = total;
    }
    while ((plen > 0) &&
           ((data[plen - 1] == '\r') || (data[plen - 1] == '\n'))) {
        plen--;
    }
    if ((plen == 0) || (plen > V380_CONFIG_PASSWORD_MAX) || (plen >= out_cap)) {
        set_err_named(p, line, label,
                      "password must be 1..48 bytes after CR/LF trim");
        return V380_CONFIG_E_PASSWORD;
    }
    (void)memcpy(out, data, plen);
    out[plen] = '\0';
    *out_len = plen;
    return V380_CONFIG_OK;
}

/* Reads the first line of an already validated password file. The file is
 * read into a fixed buffer and wiped before returning (secrets handling). */
static v380_config_err read_password(parser_ctx *p, int fd, unsigned line,
                                     const char *label, char *out,
                                     size_t out_cap, size_t *out_len)
{
    if (!V380_ASSERT(p != NULL) || !V380_ASSERT(fd >= 0) ||
        !V380_ASSERT(label != NULL) || !V380_ASSERT(out != NULL) ||
        !V380_ASSERT(out_cap > 0) || !V380_ASSERT(out_len != NULL)) {
        return V380_CONFIG_E_PASSWORD;
    }
    char data[V380_CONFIG_PASSWORD_READ_MAX];
    size_t total = 0;
    unsigned retries = 0;
    while (total < sizeof(data)) {
        ssize_t r = read(fd, data + total, sizeof(data) - total);
        if (r < 0) {
            if ((errno == EINTR) && (retries < 100)) {
                retries++;
                continue; /* bounded retry (rule 2) */
            }
            v380_crypto_zero(data, sizeof(data));
            set_err_named(p, line, label, "read error");
            return V380_CONFIG_E_PASSWORD;
        }
        if (r == 0) {
            break;
        }
        total += (size_t)r;
    }
    v380_config_err rc =
        decode_password(p, data, total, line, label, out, out_cap, out_len);
    v380_crypto_zero(data, sizeof(data));
    return rc;
}

/* Validates one password-file path, reads its secret, and stores both the
 * path and password into caller-owned fixed buffers. */
static v380_config_err load_password_value(parser_ctx *p, const char *val,
                                           size_t vlen, unsigned line,
                                           const char *label, char *path_out,
                                           size_t path_cap, char *out,
                                           size_t out_cap, size_t *out_len)
{
    if (!V380_ASSERT(p != NULL) || !V380_ASSERT(val != NULL) ||
        !V380_ASSERT(label != NULL) || !V380_ASSERT(path_out != NULL) ||
        !V380_ASSERT(out != NULL) || !V380_ASSERT(out_cap > 0) ||
        !V380_ASSERT(out_len != NULL)) {
        return V380_CONFIG_E_SYNTAX;
    }
    char pbuf[V380_CONFIG_PATH_MAX];
    if ((vlen == 0) || (vlen >= sizeof(pbuf)) || (vlen >= path_cap)) {
        set_err_named(p, line, label, "path must be 1..1023 bytes");
        return V380_CONFIG_E_VALUE;
    }
    for (size_t i = 0; i < vlen; i++) {
        if ((unsigned char)val[i] < 0x20) {
            set_err_named(p, line, label, "control character in path");
            return V380_CONFIG_E_VALUE;
        }
    }
    (void)memcpy(pbuf, val, vlen);
    pbuf[vlen] = '\0';
    size_t plen = 0;
    v380_config_err rc;
    if (p->mem_mode) {
        rc = decode_password(p, (p->pw_buf != NULL) ? p->pw_buf : "", p->pw_len,
                             line, label, out, out_cap, &plen);
    } else {
        int fd = open_password_file(p, pbuf, line, label);
        if (fd < 0) {
            return V380_CONFIG_E_PASSWORD;
        }
        rc = read_password(p, fd, line, label, out, out_cap, &plen);
        close_best_effort(fd);
    }
    if (rc != V380_CONFIG_OK) {
        return rc;
    }
    (void)memcpy(path_out, pbuf, vlen + 1);
    *out_len = plen;
    return V380_CONFIG_OK;
}

static v380_config_err apply_password_file(parser_ctx *p, const char *val,
                                           size_t vlen, unsigned line)
{
    if (!V380_ASSERT(p != NULL) || !V380_ASSERT(val != NULL) ||
        !V380_ASSERT(p->cam != NULL)) {
        return V380_CONFIG_E_SYNTAX;
    }
    return load_password_value(p, val, vlen, line, "password_file",
                               p->cam->password_file,
                               sizeof(p->cam->password_file), p->cam->password,
                               sizeof(p->cam->password), &p->cam->password_len);
}

/* Marks a key as seen; the caller keeps the per-section flag. */
static v380_config_err dup_key(parser_ctx *p, const char *key, size_t klen,
                               unsigned line, bool *flag)
{
    if (!V380_ASSERT(p != NULL) || !V380_ASSERT(key != NULL) ||
        !V380_ASSERT(flag != NULL)) {
        return V380_CONFIG_E_SYNTAX;
    }
    if (*flag) {
        set_err_tok(p, line, "duplicate key", key, klen);
        return V380_CONFIG_E_DUPLICATE;
    }
    *flag = true;
    return V380_CONFIG_OK;
}

static v380_config_err apply_server_addr(parser_ctx *p, v380_server_config *srv,
                                         const char *key, size_t klen,
                                         const char *val, size_t vlen,
                                         unsigned line, bool http)
{
    if (!V380_ASSERT(p != NULL) || !V380_ASSERT(srv != NULL) ||
        !V380_ASSERT(val != NULL) || !V380_ASSERT(key != NULL)) {
        return V380_CONFIG_E_SYNTAX;
    }
    v380_config_err rc =
        dup_key(p, key, klen, line, http ? &p->set_http_bind : &p->set_bind);
    if (rc != V380_CONFIG_OK) {
        return rc;
    }
    char *dst = http ? srv->http_bind : srv->bind;
    v380_ip_addr *addr = http ? &srv->http_bind_addr : &srv->bind_addr;
    size_t cap = http ? sizeof(srv->http_bind) : sizeof(srv->bind);
    if (!parse_ip_span(val, vlen, addr, dst, cap)) {
        char msg[V380_CONFIG_MSG_MAX];
        (void)snprintf(msg, sizeof(msg), "%.*s must be an IPv4 or IPv6 literal",
                       (int)klen, key);
        set_err(p, line, msg);
        return V380_CONFIG_E_VALUE;
    }
    return V380_CONFIG_OK;
}

static bool valid_auth_user(const char *s, size_t n)
{
    if (!V380_ASSERT(s != NULL) || !V380_ASSERT(n > 0)) {
        return false;
    }
    for (size_t i = 0; i < n; i++) {
        char c = s[i];
        if (!c_is_alnum(c) && (c != '.') && (c != '_') && (c != '-') &&
            (c != '@')) {
            return false;
        }
    }
    return true;
}

static v380_config_err
apply_server_auth_user(parser_ctx *p, v380_server_config *srv, const char *key,
                       size_t klen, const char *val, size_t vlen, unsigned line)
{
    if (!V380_ASSERT(p != NULL) || !V380_ASSERT(srv != NULL) ||
        !V380_ASSERT(key != NULL) || !V380_ASSERT(val != NULL)) {
        return V380_CONFIG_E_SYNTAX;
    }
    v380_config_err rc = dup_key(p, key, klen, line, &p->set_auth_user);
    if (rc != V380_CONFIG_OK) {
        return rc;
    }
    if ((vlen == 0) || (vlen > V380_CONFIG_USERNAME_MAX) ||
        !valid_auth_user(val, vlen)) {
        set_err(p, line, "auth_user must be 1..32 bytes of [A-Za-z0-9._@-]");
        return V380_CONFIG_E_VALUE;
    }
    (void)memcpy(srv->auth_user, val, vlen);
    srv->auth_user[vlen] = '\0';
    return V380_CONFIG_OK;
}

static v380_config_err apply_server_auth_password(parser_ctx *p,
                                                  v380_server_config *srv,
                                                  const char *key, size_t klen,
                                                  const char *val, size_t vlen,
                                                  unsigned line)
{
    if (!V380_ASSERT(p != NULL) || !V380_ASSERT(srv != NULL) ||
        !V380_ASSERT(key != NULL) || !V380_ASSERT(val != NULL)) {
        return V380_CONFIG_E_SYNTAX;
    }
    v380_config_err rc =
        dup_key(p, key, klen, line, &p->set_auth_password_file);
    if (rc != V380_CONFIG_OK) {
        return rc;
    }
    return load_password_value(
        p, val, vlen, line, "auth_password_file", srv->auth_password_file,
        sizeof(srv->auth_password_file), srv->auth_password,
        sizeof(srv->auth_password), &srv->auth_password_len);
}

static v380_config_err apply_server_ports(parser_ctx *p,
                                          v380_server_config *srv,
                                          const char *key, size_t klen,
                                          const char *val, size_t vlen,
                                          unsigned line, bool rtsp)
{
    if (!V380_ASSERT(p != NULL) || !V380_ASSERT(srv != NULL) ||
        !V380_ASSERT(val != NULL)) {
        return V380_CONFIG_E_SYNTAX;
    }
    v380_config_err rc =
        dup_key(p, key, klen, line, rtsp ? &p->set_rtsp_port
                                         : &p->set_http_port);
    if (rc != V380_CONFIG_OK) {
        return rc;
    }
    uint32_t port = 0;
    if (!parse_u32_span(val, vlen, 1, 65535, &port)) {
        set_err(p, line, "port must be a decimal value in 1..65535");
        return V380_CONFIG_E_VALUE;
    }
    if (rtsp) {
        srv->rtsp_port = (uint16_t)port;
    } else {
        srv->http_port = (uint16_t)port;
    }
    return V380_CONFIG_OK;
}

static v380_config_err apply_server_level(parser_ctx *p,
                                          v380_server_config *srv,
                                          const char *key, size_t klen,
                                          const char *val, size_t vlen,
                                          unsigned line)
{
    if (!V380_ASSERT(p != NULL) || !V380_ASSERT(srv != NULL) ||
        !V380_ASSERT(val != NULL)) {
        return V380_CONFIG_E_SYNTAX;
    }
    v380_config_err rc = dup_key(p, key, klen, line, &p->set_log_level);
    if (rc != V380_CONFIG_OK) {
        return rc;
    }
    char lbuf[V380_CONFIG_TOKEN_MAX];
    if ((vlen == 0) || (vlen >= sizeof(lbuf))) {
        set_err(p, line, "log_level must be debug|info|warn|error");
        return V380_CONFIG_E_VALUE;
    }
    (void)memcpy(lbuf, val, vlen);
    lbuf[vlen] = '\0';
    if (!v380_log_parse_level(lbuf, &srv->log_level)) {
        set_err(p, line, "log_level must be debug|info|warn|error");
        return V380_CONFIG_E_VALUE;
    }
    return V380_CONFIG_OK;
}

static v380_config_err apply_server_mode(parser_ctx *p, v380_server_config *srv,
                                         const char *key, size_t klen,
                                         const char *val, size_t vlen,
                                         unsigned line)
{
    if (!V380_ASSERT(p != NULL) || !V380_ASSERT(srv != NULL) ||
        !V380_ASSERT(val != NULL)) {
        return V380_CONFIG_E_SYNTAX;
    }
    v380_config_err rc = dup_key(p, key, klen, line, &p->set_stream_mode);
    if (rc != V380_CONFIG_OK) {
        return rc;
    }
    if (span_is(val, vlen, "on_demand")) {
        srv->always_on = false;
    } else if (span_is(val, vlen, "always")) {
        srv->always_on = true;
    } else {
        set_err(p, line, "stream_mode must be on_demand|always");
        return V380_CONFIG_E_VALUE;
    }
    return V380_CONFIG_OK;
}

static v380_config_err apply_server_key(parser_ctx *p, const char *key,
                                        size_t klen, const char *val,
                                        size_t vlen, unsigned line)
{
    if (!V380_ASSERT(p != NULL) || !V380_ASSERT(key != NULL) ||
        !V380_ASSERT(val != NULL) || !V380_ASSERT(p->in_server)) {
        return V380_CONFIG_E_SYNTAX;
    }
    v380_server_config *srv = &p->cfg->server;

    if (span_is(key, klen, "bind") || span_is(key, klen, "http_bind")) {
        return apply_server_addr(p, srv, key, klen, val, vlen, line,
                                 span_is(key, klen, "http_bind"));
    }
    if (span_is(key, klen, "rtsp_port") || span_is(key, klen, "http_port")) {
        return apply_server_ports(p, srv, key, klen, val, vlen, line,
                                  span_is(key, klen, "rtsp_port"));
    }
    if (span_is(key, klen, "log_level")) {
        return apply_server_level(p, srv, key, klen, val, vlen, line);
    }
    if (span_is(key, klen, "stream_mode")) {
        return apply_server_mode(p, srv, key, klen, val, vlen, line);
    }
    if (span_is(key, klen, "auth_user")) {
        return apply_server_auth_user(p, srv, key, klen, val, vlen, line);
    }
    if (span_is(key, klen, "auth_password_file")) {
        return apply_server_auth_password(p, srv, key, klen, val, vlen, line);
    }
    set_err_tok(p, line, "unknown key", key, klen);
    return V380_CONFIG_E_UNKNOWN_KEY;
}

static v380_config_err apply_username(parser_ctx *p, v380_camera_config *cam,
                                      const char *val, size_t vlen,
                                      unsigned line)
{
    if (!V380_ASSERT(p != NULL) || !V380_ASSERT(cam != NULL) ||
        !V380_ASSERT(val != NULL)) {
        return V380_CONFIG_E_SYNTAX;
    }
    if ((vlen == 0) || (vlen > V380_CONFIG_USERNAME_MAX)) {
        set_err(p, line, "username must be 1..32 bytes");
        return V380_CONFIG_E_VALUE;
    }
    for (size_t i = 0; i < vlen; i++) {
        unsigned char c = (unsigned char)val[i];
        if ((c < 0x21) || (c > 0x7e)) {
            set_err(p, line, "username must be printable ASCII without spaces");
            return V380_CONFIG_E_VALUE;
        }
    }
    (void)memcpy(cam->username, val, vlen);
    cam->username[vlen] = '\0';
    return V380_CONFIG_OK;
}

/* Shared id/port numeric handling: duplicate detection, decimal parsing, and
 * range validation; is_id selects the 32-bit id or the 16-bit port field. */
static v380_config_err apply_camera_number(parser_ctx *p,
                                           v380_camera_config *cam,
                                           const char *key, size_t klen,
                                           const char *val, size_t vlen,
                                           unsigned line, bool is_id)
{
    if (!V380_ASSERT(p != NULL) || !V380_ASSERT(cam != NULL) ||
        !V380_ASSERT(key != NULL) || !V380_ASSERT(val != NULL)) {
        return V380_CONFIG_E_SYNTAX;
    }
    v380_config_err rc = dup_key(p, key, klen, line,
                                 is_id ? &p->cam_set_id : &p->cam_set_port);
    if (rc != V380_CONFIG_OK) {
        return rc;
    }
    uint32_t value = 0;
    uint32_t hi = is_id ? 0xFFFFFFFFu : 65535u;
    if (!parse_u32_span(val, vlen, 1, hi, &value)) {
        set_err(p, line,
                is_id ? "id must be a decimal value in 1..4294967295"
                      : "port must be a decimal value in 1..65535");
        return V380_CONFIG_E_VALUE;
    }
    if (is_id) {
        cam->id = value;
    } else {
        cam->port = (uint16_t)value;
    }
    return V380_CONFIG_OK;
}

static v380_config_err apply_camera_ip(parser_ctx *p, v380_camera_config *cam,
                                       const char *key, size_t klen,
                                       const char *val, size_t vlen,
                                       unsigned line)
{
    if (!V380_ASSERT(p != NULL) || !V380_ASSERT(cam != NULL) ||
        !V380_ASSERT(key != NULL) || !V380_ASSERT(val != NULL)) {
        return V380_CONFIG_E_SYNTAX;
    }
    v380_config_err rc = dup_key(p, key, klen, line, &p->cam_set_ip);
    if (rc != V380_CONFIG_OK) {
        return rc;
    }
    if (!parse_ipv4_span(val, vlen, &cam->ip_net, cam->ip, sizeof(cam->ip))) {
        set_err(p, line, "ip must be an IPv4 literal");
        return V380_CONFIG_E_VALUE;
    }
    return V380_CONFIG_OK;
}

/* An on|off camera key (audio, ptz_step). dup marks the key as seen so a
 * second occurrence is a duplicate; *target receives the value. */
static v380_config_err apply_camera_switch(parser_ctx *p, const char *key,
                                           size_t klen, const char *val,
                                           size_t vlen, unsigned line,
                                           bool *dup, bool *target)
{
    if (!V380_ASSERT(p != NULL) || !V380_ASSERT(val != NULL) ||
        !V380_ASSERT(dup != NULL) || !V380_ASSERT(target != NULL)) {
        return V380_CONFIG_E_SYNTAX;
    }
    v380_config_err rc = dup_key(p, key, klen, line, dup);
    if (rc != V380_CONFIG_OK) {
        return rc;
    }
    if (span_is(val, vlen, "on")) {
        *target = true;
    } else if (span_is(val, vlen, "off")) {
        *target = false;
    } else {
        char msg[V380_CONFIG_MSG_MAX];
        (void)snprintf(msg, sizeof(msg), "%.*s must be on|off", (int)klen,
                       key);
        set_err(p, line, msg);
        return V380_CONFIG_E_VALUE;
    }
    return V380_CONFIG_OK;
}

static v380_config_err apply_camera_key(parser_ctx *p, const char *key,
                                        size_t klen, const char *val,
                                        size_t vlen, unsigned line)
{
    if (!V380_ASSERT(p != NULL) || !V380_ASSERT(key != NULL) ||
        !V380_ASSERT(val != NULL) || !V380_ASSERT(p->cam != NULL)) {
        return V380_CONFIG_E_SYNTAX;
    }
    v380_camera_config *cam = p->cam;
    if (span_is(key, klen, "id") || span_is(key, klen, "port")) {
        return apply_camera_number(p, cam, key, klen, val, vlen, line,
                                   span_is(key, klen, "id"));
    }
    if (span_is(key, klen, "ip")) {
        return apply_camera_ip(p, cam, key, klen, val, vlen, line);
    }
    v380_config_err rc;
    if (span_is(key, klen, "username")) {
        rc = dup_key(p, key, klen, line, &p->cam_set_username);
        if (rc != V380_CONFIG_OK) {
            return rc;
        }
        return apply_username(p, cam, val, vlen, line);
    }
    if (span_is(key, klen, "password_file")) {
        rc = dup_key(p, key, klen, line, &p->cam_set_password_file);
        if (rc != V380_CONFIG_OK) {
            return rc;
        }
        return apply_password_file(p, val, vlen, line);
    }
    if (span_is(key, klen, "streams")) {
        rc = dup_key(p, key, klen, line, &p->cam_set_streams);
        if (rc != V380_CONFIG_OK) {
            return rc;
        }
        return parse_streams(p, val, vlen, line);
    }
    if (span_is(key, klen, "audio")) {
        return apply_camera_switch(p, key, klen, val, vlen, line,
                                   &p->cam_set_audio, &cam->audio);
    }
    if (span_is(key, klen, "ptz_step")) {
        return apply_camera_switch(p, key, klen, val, vlen, line,
                                   &p->cam_set_ptz_step, &cam->ptz_step);
    }
    set_err_tok(p, line, "unknown key", key, klen);
    return V380_CONFIG_E_UNKNOWN_KEY;
}

static v380_config_err parse_section(parser_ctx *p, const char *s, size_t n,
                                     unsigned line)
{
    if (!V380_ASSERT(p != NULL) || !V380_ASSERT(s != NULL) ||
        !V380_ASSERT(n > 0)) {
        return V380_CONFIG_E_SYNTAX;
    }
    if (span_is(s, n, "server")) {
        if (p->seen_server) {
            set_err(p, line, "duplicate [server] section");
            return V380_CONFIG_E_DUPLICATE;
        }
        p->seen_server = true;
        p->in_server = true;
        p->cam = NULL;
        return V380_CONFIG_OK;
    }
    if ((n >= 7) && (memcmp(s, "camera", 6) == 0) && c_is_ws(s[6])) {
        span nm = trim_span((span){ .s = s + 6, .n = n - 6 });
        if ((nm.n == 0) || (nm.n > V380_CONFIG_NAME_MAX)) {
            set_err(p, line, "camera name must be 1..64 characters");
            return V380_CONFIG_E_VALUE;
        }
        if (!valid_camera_name(nm.s, nm.n)) {
            set_err(p, line,
                    "camera name must be [A-Za-z0-9_-], starting alphanumeric");
            return V380_CONFIG_E_VALUE;
        }
        if (p->cfg->camera_count >= V380_CONFIG_MAX_CAMERAS) {
            set_err(p, line, "more than 16 cameras configured");
            return V380_CONFIG_E_LIMIT;
        }
        for (size_t i = 0; i < p->cfg->camera_count; i++) {
            if (span_is(nm.s, nm.n, p->cfg->cameras[i].name)) {
                set_err(p, line, "duplicate camera name");
                return V380_CONFIG_E_DUPLICATE;
            }
        }
        v380_camera_config *cam = &p->cfg->cameras[p->cfg->camera_count];
        (void)memcpy(cam->name, nm.s, nm.n);
        cam->name[nm.n] = '\0';
        cam->port = V380_CONFIG_CAMERA_PORT_DEFAULT;
        cam->audio = true; /* audio = on unless the section says otherwise */
        p->cfg->camera_count++;
        p->cam = cam;
        p->in_server = false;
        p->cam_set_id = false;
        p->cam_set_ip = false;
        p->cam_set_port = false;
        p->cam_set_username = false;
        p->cam_set_password_file = false;
        p->cam_set_streams = false;
        p->cam_set_audio = false;
        p->cam_set_ptz_step = false;
        return V380_CONFIG_OK;
    }
    set_err_tok(p, line, "unknown section", s, n);
    return V380_CONFIG_E_UNKNOWN_SECTION;
}

static v380_config_err parse_section_line(parser_ctx *p, const char *raw,
                                          size_t i, size_t len, unsigned line)
{
    if (!V380_ASSERT(p != NULL) || !V380_ASSERT(raw != NULL) ||
        !V380_ASSERT(i < len)) {
        return V380_CONFIG_E_SYNTAX;
    }
    size_t j = i + 1;
    while ((j < len) && (raw[j] != ']')) {
        j++;
    }
    if (j == len) {
        set_err(p, line, "section header is missing ']'");
        return V380_CONFIG_E_SYNTAX;
    }
    size_t k = j + 1;
    while ((k < len) && c_is_ws(raw[k])) {
        k++;
    }
    if (k != len) {
        set_err(p, line, "unexpected text after ']'");
        return V380_CONFIG_E_SYNTAX;
    }
    span sec = trim_span((span){ .s = raw + i + 1, .n = j - i - 1 });
    if (sec.n == 0) {
        set_err(p, line, "empty section header");
        return V380_CONFIG_E_SYNTAX;
    }
    return parse_section(p, sec.s, sec.n, line);
}

static v380_config_err parse_key_value(parser_ctx *p, const char *raw,
                                       size_t i, size_t len, unsigned line)
{
    if (!V380_ASSERT(p != NULL) || !V380_ASSERT(raw != NULL) ||
        !V380_ASSERT(i < len)) {
        return V380_CONFIG_E_SYNTAX;
    }
    size_t eq = i;
    while ((eq < len) && (raw[eq] != '=')) {
        eq++;
    }
    if (eq == len) {
        set_err(p, line, "expected 'key = value'");
        return V380_CONFIG_E_SYNTAX;
    }
    span key = trim_span((span){ .s = raw + i, .n = eq - i });
    span val = trim_span((span){ .s = raw + eq + 1, .n = len - eq - 1 });
    if (key.n == 0) {
        set_err(p, line, "empty key");
        return V380_CONFIG_E_SYNTAX;
    }
    if (val.n == 0) {
        set_err_tok(p, line, "empty value for key", key.s, key.n);
        return V380_CONFIG_E_VALUE;
    }
    if (p->in_server) {
        return apply_server_key(p, key.s, key.n, val.s, val.n, line);
    }
    if (p->cam != NULL) {
        return apply_camera_key(p, key.s, key.n, val.s, val.n, line);
    }
    set_err_tok(p, line, "key outside of any section", key.s, key.n);
    return V380_CONFIG_E_SYNTAX;
}

static v380_config_err parse_line(parser_ctx *p, const char *raw, size_t len,
                                  unsigned line)
{
    if (!V380_ASSERT(p != NULL) || !V380_ASSERT(raw != NULL) ||
        !V380_ASSERT(len <= V380_CONFIG_LINE_MAX)) {
        return V380_CONFIG_E_SYNTAX;
    }
    size_t i = 0;
    while ((i < len) && c_is_ws(raw[i])) {
        i++;
    }
    if ((i == len) || (raw[i] == '#')) {
        return V380_CONFIG_OK; /* blank or comment line */
    }
    /* Inline comments start at a '#' preceded by whitespace. */
    for (size_t j = i + 1; j < len; j++) {
        if ((raw[j] == '#') && c_is_ws(raw[j - 1])) {
            len = j;
            break;
        }
    }
    while ((len > 0) && c_is_ws(raw[len - 1])) {
        len--;
    }

    if (raw[i] == '[') {
        return parse_section_line(p, raw, i, len, line);
    }
    return parse_key_value(p, raw, i, len, line);
}

/* Reads one line without the terminator; rejects NUL bytes and lines longer
 * than cap so no input can silently truncate (rule 7). */
static line_status read_line(FILE *f, char *buf, size_t cap, size_t *out_len)
{
    if (!V380_ASSERT(f != NULL) || !V380_ASSERT(buf != NULL) ||
        !V380_ASSERT(cap > 0) || !V380_ASSERT(out_len != NULL)) {
        return V380_LSTAT_IO;
    }
    /* At most cap + 1 characters are examined (rule 2): cap are stored,
     * and the next one only decides between a terminator and an overlong
     * line. */
    size_t len;
    for (len = 0; len <= cap; len++) {
        int c = fgetc(f);
        if (c == EOF) {
            if (ferror(f) != 0) {
                return V380_LSTAT_IO;
            }
            if (len == 0) {
                return V380_LSTAT_EOF;
            }
            break;
        }
        if (c == '\n') {
            break;
        }
        if (c == '\0') {
            return V380_LSTAT_NUL;
        }
        if (len == cap) {
            return V380_LSTAT_LONG;
        }
        buf[len] = (char)c;
    }
    if ((len > 0) && (buf[len - 1] == '\r')) {
        len--;
    }
    *out_len = len;
    return V380_LSTAT_OK;
}

static v380_config_err parse_file(parser_ctx *p, FILE *f)
{
    if (!V380_ASSERT(p != NULL) || !V380_ASSERT(f != NULL)) {
        return V380_CONFIG_E_READ;
    }
    char line[V380_CONFIG_LINE_MAX];
    /* The loop reads one line past the limit so exactly 4096 lines are
     * accepted and the 4097th is rejected (rule 2: the bound is explicit). */
    for (unsigned lineno = 1; lineno <= V380_CONFIG_MAX_LINES + 1; lineno++) {
        size_t len = 0;
        line_status st = read_line(f, line, sizeof(line), &len);
        if (st == V380_LSTAT_EOF) {
            return V380_CONFIG_OK;
        }
        if (lineno > V380_CONFIG_MAX_LINES) {
            set_err(p, 0, "config file has too many lines");
            return V380_CONFIG_E_LIMIT;
        }
        if (st == V380_LSTAT_IO) {
            set_err(p, lineno, "read error");
            return V380_CONFIG_E_READ;
        }
        if (st == V380_LSTAT_LONG) {
            set_err(p, lineno, "line too long");
            return V380_CONFIG_E_SYNTAX;
        }
        if (st == V380_LSTAT_NUL) {
            set_err(p, lineno, "NUL byte in config file");
            return V380_CONFIG_E_SYNTAX;
        }
        v380_config_err rc = parse_line(p, line, len, lineno);
        if (rc != V380_CONFIG_OK) {
            return rc;
        }
    }
    return V380_CONFIG_E_LIMIT; /* unreachable: the bound returns above */
}

static void set_cam_err(parser_ctx *p, const v380_camera_config *cam,
                        const char *what)
{
    if (!V380_ASSERT(p != NULL) || !V380_ASSERT(cam != NULL) ||
        !V380_ASSERT(what != NULL)) {
        return;
    }
    char msg[V380_CONFIG_MSG_MAX];
    (void)snprintf(msg, sizeof(msg), "camera '%.64s': %.96s", cam->name, what);
    set_err(p, 0, msg);
}

/* Rejects duplicate device ids across cameras (bounded 16x16 scan). */
static v380_config_err validate_unique_ids(parser_ctx *p)
{
    if (!V380_ASSERT(p != NULL) || !V380_ASSERT(p->cfg != NULL) ||
        !V380_ASSERT(p->cfg->camera_count <= V380_CONFIG_MAX_CAMERAS)) {
        return V380_CONFIG_E_SYNTAX;
    }
    for (size_t i = 0; i < p->cfg->camera_count; i++) {
        for (size_t j = i + 1; j < p->cfg->camera_count; j++) {
            if (p->cfg->cameras[i].id == p->cfg->cameras[j].id) {
                char msg[V380_CONFIG_MSG_MAX];
                (void)snprintf(msg, sizeof(msg),
                               "camera '%.64s': duplicate device id",
                               p->cfg->cameras[j].name);
                set_err(p, 0, msg);
                return V380_CONFIG_E_DUPLICATE;
            }
        }
    }
    return V380_CONFIG_OK;
}

/* Validates one camera section and fills the username default. */
static v380_config_err validate_camera(parser_ctx *p, v380_camera_config *cam)
{
    if (!V380_ASSERT(p != NULL) || !V380_ASSERT(cam != NULL) ||
        !V380_ASSERT(cam->name[0] != '\0')) {
        return V380_CONFIG_E_SYNTAX;
    }
    if (cam->id == 0) {
        set_cam_err(p, cam, "missing id");
        return V380_CONFIG_E_MISSING;
    }
    if (cam->ip[0] == '\0') {
        set_cam_err(p, cam, "missing ip");
        return V380_CONFIG_E_MISSING;
    }
    if ((cam->ip_net == INADDR_ANY) || (cam->ip_net == INADDR_BROADCAST)) {
        set_cam_err(p, cam, "ip must be a unicast address");
        return V380_CONFIG_E_VALUE;
    }
    if (!V380_ASSERT(cam->port != 0)) {
        return V380_CONFIG_E_SYNTAX;
    }
    if (cam->password_file[0] == '\0') {
        set_cam_err(p, cam, "missing password_file");
        return V380_CONFIG_E_MISSING;
    }
    if (!cam->has_stream[V380_STREAM_SD] && !cam->has_stream[V380_STREAM_HD]) {
        set_cam_err(p, cam, "missing streams");
        return V380_CONFIG_E_MISSING;
    }
    if (cam->username[0] == '\0') {
        /* Username defaults to the device id (PLAN.md section 13.1). */
        (void)snprintf(cam->username, sizeof(cam->username), "%u",
                       (unsigned)cam->id);
    }
    return V380_CONFIG_OK;
}

static v380_config_err validate_config(parser_ctx *p)
{
    if (!V380_ASSERT(p != NULL) || !V380_ASSERT(p->cfg != NULL) ||
        !V380_ASSERT(p->cfg->camera_count <= V380_CONFIG_MAX_CAMERAS)) {
        return V380_CONFIG_E_SYNTAX;
    }
    if (!p->set_http_bind) {
        (void)memcpy(p->cfg->server.http_bind, p->cfg->server.bind,
                     sizeof(p->cfg->server.http_bind));
        p->cfg->server.http_bind_addr = p->cfg->server.bind_addr;
    }
    if (p->cfg->server.auth_password_file[0] != '\0') {
        if (p->cfg->server.auth_user[0] == '\0') {
            (void)memcpy(p->cfg->server.auth_user, "v380", sizeof("v380"));
        }
    } else if (p->cfg->server.auth_user[0] != '\0') {
        set_err(p, 0, "auth_user requires auth_password_file");
        return V380_CONFIG_E_MISSING;
    }
    if (p->cfg->server.rtsp_port == p->cfg->server.http_port) {
        set_err(p, 0, "rtsp_port and http_port must differ");
        return V380_CONFIG_E_VALUE;
    }
    if (p->cfg->camera_count == 0) {
        set_err(p, 0, "no [camera] section found");
        return V380_CONFIG_E_MISSING;
    }
    v380_config_err rc = validate_unique_ids(p);
    if (rc != V380_CONFIG_OK) {
        return rc;
    }
    for (size_t i = 0; i < p->cfg->camera_count; i++) {
        rc = validate_camera(p, &p->cfg->cameras[i]);
        if (rc != V380_CONFIG_OK) {
            return rc;
        }
    }
    return V380_CONFIG_OK;
}

static void init_defaults(v380_config *cfg)
{
    if (!V380_ASSERT(cfg != NULL)) {
        return;
    }
    (void)memcpy(cfg->server.bind, V380_CONFIG_DEFAULT_BIND,
                 sizeof(V380_CONFIG_DEFAULT_BIND));
    v380_net_ipv4(htonl(INADDR_LOOPBACK), &cfg->server.bind_addr);
    (void)memcpy(cfg->server.http_bind, V380_CONFIG_DEFAULT_BIND,
                 sizeof(V380_CONFIG_DEFAULT_BIND));
    v380_net_ipv4(htonl(INADDR_LOOPBACK), &cfg->server.http_bind_addr);
    cfg->server.rtsp_port = 8554;
    cfg->server.http_port = 8080;
    cfg->server.log_level = V380_LOG_INFO;
    cfg->server.always_on = false;
}

/* Opens and validates the config file without ever blocking on a FIFO: the
 * O_NONBLOCK open returns immediately and the regular-file check rejects
 * everything else before fprintf-based parsing starts. */
static FILE *open_config_file(parser_ctx *p, const char *path)
{
    if (!V380_ASSERT(p != NULL) || !V380_ASSERT(path != NULL)) {
        return NULL;
    }
    int fd = open(path, O_RDONLY | O_CLOEXEC | O_NONBLOCK);
    if (fd < 0) {
        char msg[V380_CONFIG_MSG_MAX];
        (void)snprintf(msg, sizeof(msg), "cannot open file: %s",
                       strerror(errno));
        set_err(p, 0, msg);
        return NULL;
    }
    struct stat st;
    if (fstat(fd, &st) != 0) {
        close_best_effort(fd);
        set_err(p, 0, "config file: cannot stat");
        return NULL;
    }
    if (!S_ISREG(st.st_mode)) {
        close_best_effort(fd);
        set_err(p, 0, "config file: not a regular file");
        return NULL;
    }
    FILE *f = fdopen(fd, "r");
    if (f == NULL) {
        close_best_effort(fd);
        set_err(p, 0, "config file: cannot open stream");
        return NULL;
    }
    return f;
}

v380_config_err v380_config_load(const char *path, v380_config *cfg, char *err,
                                 size_t errlen)
{
    if (!V380_ASSERT(cfg != NULL)) {
        return V380_CONFIG_E_READ;
    }
    if (!V380_ASSERT(path != NULL) ||
        !V380_ASSERT((err == NULL) || (errlen > 0))) {
        v380_config_zero(cfg); /* never leave stale secrets in the caller */
        return V380_CONFIG_E_READ;
    }
    v380_config_zero(cfg);
    if ((err != NULL) && (errlen > 0)) {
        err[0] = '\0';
    }

    parser_ctx p;
    (void)memset(&p, 0, sizeof(p));
    p.path = path;
    p.err = err;
    p.errlen = errlen;
    p.cfg = cfg;
    init_defaults(cfg);

    FILE *f = open_config_file(&p, path);
    if (f == NULL) {
        v380_config_zero(cfg);
        return V380_CONFIG_E_OPEN;
    }
    v380_config_err rc = parse_file(&p, f);
    if (fclose(f) != 0) {
        /* Buffered reads are done; a close failure would mean lost data. */
        set_err(&p, 0, "read error at close");
        v380_config_zero(cfg);
        return V380_CONFIG_E_READ;
    }
    if (rc == V380_CONFIG_OK) {
        rc = validate_config(&p);
    }
    if (rc != V380_CONFIG_OK) {
        v380_config_zero(cfg);
    }
    return rc;
}

/* Reads one line from an in-memory buffer with the exact length, NUL, and
 * CRLF rules used by read_line(). */
static line_status read_mem_line(const char *src, size_t total, size_t *pos,
                                 char *buf, size_t cap, size_t *out_len)
{
    if (!V380_ASSERT((src != NULL) || (total == 0u)) ||
        !V380_ASSERT(pos != NULL) || !V380_ASSERT(buf != NULL) ||
        !V380_ASSERT(out_len != NULL)) {
        return V380_LSTAT_IO;
    }
    if (*pos >= total) {
        return V380_LSTAT_EOF;
    }
    size_t len = 0u;
    for (; (*pos < total) && (len <= cap); len++) {
        char c = src[(*pos)++];
        if (c == '\n') {
            break;
        }
        if (c == '\0') {
            return V380_LSTAT_NUL;
        }
        if (len == cap) {
            return V380_LSTAT_LONG;
        }
        buf[len] = c;
    }
    if ((len > 0u) && (buf[len - 1u] == '\r')) {
        len--;
    }
    *out_len = len;
    return V380_LSTAT_OK;
}

static v380_config_err parse_mem(parser_ctx *p, const char *buf, size_t len)
{
    if (!V380_ASSERT(p != NULL) || !V380_ASSERT((buf != NULL) || (len == 0u))) {
        return V380_CONFIG_E_READ;
    }
    char line[V380_CONFIG_LINE_MAX];
    size_t pos = 0u;
    for (unsigned lineno = 1u; lineno <= V380_CONFIG_MAX_LINES + 1u; lineno++) {
        size_t llen = 0u;
        line_status st =
            read_mem_line(buf, len, &pos, line, sizeof(line), &llen);
        if (st == V380_LSTAT_EOF) {
            return V380_CONFIG_OK;
        }
        if (lineno > V380_CONFIG_MAX_LINES) {
            set_err(p, 0, "config file has too many lines");
            return V380_CONFIG_E_LIMIT;
        }
        if (st == V380_LSTAT_LONG) {
            set_err(p, lineno, "line too long");
            return V380_CONFIG_E_SYNTAX;
        }
        if (st == V380_LSTAT_NUL) {
            set_err(p, lineno, "NUL byte in config file");
            return V380_CONFIG_E_SYNTAX;
        }
        v380_config_err rc = parse_line(p, line, llen, lineno);
        if (rc != V380_CONFIG_OK) {
            return rc;
        }
    }
    return V380_CONFIG_E_LIMIT;
}

v380_config_err v380_config_parse_mem(const char *buf, size_t len,
                                      const char *pw_buf, size_t pw_len,
                                      v380_config *cfg, char *err,
                                      size_t errlen)
{
    if (!V380_ASSERT(cfg != NULL)) {
        return V380_CONFIG_E_READ;
    }
    if (!V380_ASSERT((buf != NULL) || (len == 0u)) ||
        !V380_ASSERT((pw_buf != NULL) || (pw_len == 0u)) ||
        !V380_ASSERT((err == NULL) || (errlen > 0u))) {
        v380_config_zero(cfg);
        return V380_CONFIG_E_READ;
    }
    v380_config_zero(cfg);
    if ((err != NULL) && (errlen > 0u)) {
        err[0] = '\0';
    }
    parser_ctx p;
    (void)memset(&p, 0, sizeof(p));
    p.path = "<memory>";
    p.err = err;
    p.errlen = errlen;
    p.cfg = cfg;
    p.mem_mode = true;
    p.pw_buf = pw_buf;
    p.pw_len = pw_len;
    init_defaults(cfg);
    v380_config_err rc = parse_mem(&p, buf, len);
    if (rc == V380_CONFIG_OK) {
        rc = validate_config(&p);
    }
    if (rc != V380_CONFIG_OK) {
        v380_config_zero(cfg);
    }
    return rc;
}
