/* SPDX-License-Identifier: GPL-2.0-only */

/* Bounded, zero-allocation iterative XML tokenizer (PLAN.md section 12.2).
 * Every loop is strictly bounded by the remaining input length or the XML
 * schema limits (rule 2); no recursion (rule 1); no heap allocation (rule 3);
 * DTD and external/custom entities are rejected explicitly. */

#include "v380/xml.h"

#include "v380/assert.h"

#include <string.h>

static bool is_xml_ws(char c)
{
    return (c == ' ') || (c == '\t') || (c == '\r') || (c == '\n');
}

static bool is_name_start(unsigned char c)
{
    return ((c >= 'A') && (c <= 'Z')) || ((c >= 'a') && (c <= 'z')) ||
           (c == '_') || (c == ':');
}

static bool is_name_char(unsigned char c)
{
    return is_name_start(c) || ((c >= '0') && (c <= '9')) || (c == '-') ||
           (c == '.');
}

static bool hex_val(char c, uint32_t *out)
{
    if (!V380_ASSERT(out != NULL)) {
        return false;
    }
    if ((c >= '0') && (c <= '9')) {
        *out = (uint32_t)(c - '0');
        return true;
    }
    if ((c >= 'a') && (c <= 'f')) {
        *out = 10u + (uint32_t)(c - 'a');
        return true;
    }
    if ((c >= 'A') && (c <= 'F')) {
        *out = 10u + (uint32_t)(c - 'A');
        return true;
    }
    return false;
}

void v380_xml_init(v380_xml_parser *p, const char *src, size_t len)
{
    if (!V380_ASSERT(p != NULL) || !V380_ASSERT((src != NULL) || (len == 0u))) {
        return;
    }
    (void)memset(p, 0, sizeof(*p));
    p->src = src;
    p->len = len;
}

const char *v380_xml_local_name(const char *qname)
{
    if (!V380_ASSERT(qname != NULL)) {
        return "";
    }
    const char *colon = strchr(qname, ':');
    return (colon != NULL) ? (colon + 1) : qname;
}

const char *v380_xml_attr(const v380_xml_token *tok, const char *local_name)
{
    if (!V380_ASSERT(tok != NULL) || !V380_ASSERT(local_name != NULL) ||
        !V380_ASSERT(tok->attr_count <= V380_XML_MAX_ATTRS)) {
        return NULL;
    }
    for (size_t i = 0u; i < tok->attr_count; i++) {
        if (strcmp(v380_xml_local_name(tok->attrs[i].name), local_name) == 0) {
            return tok->attrs[i].value;
        }
    }
    return NULL;
}

static void skip_ws(v380_xml_parser *p)
{
    if (!V380_ASSERT(p != NULL)) {
        return;
    }
    while ((p->pos < p->len) && is_xml_ws(p->src[p->pos])) {
        p->pos++;
    }
}

/* Reads an XML qualified name into out[0..V380_XML_MAX_NAME]; rejects empty,
 * oversized, or malformed names (including multiple colons). */
static v380_xml_err read_name(v380_xml_parser *p, char *out)
{
    if (!V380_ASSERT(p != NULL) || !V380_ASSERT(out != NULL)) {
        return V380_XML_E_PARAM;
    }
    if ((p->pos >= p->len) || !is_name_start((unsigned char)p->src[p->pos])) {
        return V380_XML_E_SYNTAX;
    }
    size_t n = 0u;
    unsigned colons = 0u;
    while ((p->pos < p->len) && is_name_char((unsigned char)p->src[p->pos])) {
        char c = p->src[p->pos];
        if (c == ':') {
            colons++;
            if ((colons > 1u) || (n == 0u)) {
                return V380_XML_E_SYNTAX;
            }
        }
        if (n >= (size_t)V380_XML_MAX_NAME) {
            return V380_XML_E_LIMIT;
        }
        out[n++] = c;
        p->pos++;
    }
    if ((n == 0u) || (out[n - 1u] == ':')) {
        return V380_XML_E_SYNTAX;
    }
    out[n] = '\0';
    return V380_XML_OK;
}

/* Decodes a numeric character reference ("#123" or "#x1A") into an ASCII/UTF-8
 * byte sequence; rejects NUL and control characters outside XML 1.0. */
static v380_xml_err decode_num_ref(const char *s, size_t n, char *dst,
                                   size_t dst_cap, size_t *dst_len)
{
    if (!V380_ASSERT(s != NULL) || !V380_ASSERT(dst != NULL) ||
        !V380_ASSERT(dst_len != NULL) || !V380_ASSERT(n >= 2u)) {
        return V380_XML_E_SYNTAX;
    }
    bool hex = (s[1] == 'x');
    size_t i = hex ? 2u : 1u;
    if ((i >= n) || ((n - i) > 7u)) {
        return V380_XML_E_SYNTAX;
    }
    uint32_t cp = 0u;
    for (; i < n; i++) {
        uint32_t d = 0u;
        if (hex) {
            if (!hex_val(s[i], &d)) {
                return V380_XML_E_SYNTAX;
            }
            cp = (cp << 4u) | d;
        } else {
            if ((s[i] < '0') || (s[i] > '9')) {
                return V380_XML_E_SYNTAX;
            }
            cp = (cp * 10u) + (uint32_t)(s[i] - '0');
        }
    }
    bool valid_ctrl = (cp == 0x09u) || (cp == 0x0au) || (cp == 0x0du);
    if (!valid_ctrl && ((cp < 0x20u) || (cp > 0x7eu))) {
        return V380_XML_E_SYNTAX; /* ONVIF tokens/numbers are ASCII */
    }
    if ((*dst_len + 1u) >= dst_cap) {
        return V380_XML_E_LIMIT;
    }
    dst[*dst_len] = (char)cp;
    (*dst_len)++;
    return V380_XML_OK;
}

/* Decodes one '&...;' reference starting right after '&'. Only the five
 * predefined XML entities and ASCII numeric references are allowed. */
static v380_xml_err decode_entity(v380_xml_parser *p, char *dst, size_t dst_cap,
                                  size_t *dst_len)
{
    if (!V380_ASSERT(p != NULL) || !V380_ASSERT(dst != NULL) ||
        !V380_ASSERT(dst_len != NULL)) {
        return V380_XML_E_PARAM;
    }
    size_t start = p->pos;
    size_t max_end = ((p->pos + 12u) < p->len) ? (p->pos + 12u) : p->len;
    while ((p->pos < max_end) && (p->src[p->pos] != ';')) {
        if (p->src[p->pos] == '\0') {
            return V380_XML_E_SYNTAX;
        }
        p->pos++;
    }
    if ((p->pos >= p->len) || (p->src[p->pos] != ';')) {
        return V380_XML_E_SYNTAX;
    }
    const char *ent = p->src + start;
    size_t elen = p->pos - start;
    p->pos++; /* consume ';' */
    if ((elen >= 2u) && (ent[0] == '#')) {
        return decode_num_ref(ent, elen, dst, dst_cap, dst_len);
    }
    char ch = '\0';
    if ((elen == 2u) && (memcmp(ent, "lt", 2u) == 0)) {
        ch = '<';
    } else if ((elen == 2u) && (memcmp(ent, "gt", 2u) == 0)) {
        ch = '>';
    } else if ((elen == 3u) && (memcmp(ent, "amp", 3u) == 0)) {
        ch = '&';
    } else if ((elen == 4u) && (memcmp(ent, "quot", 4u) == 0)) {
        ch = '"';
    } else if ((elen == 4u) && (memcmp(ent, "apos", 4u) == 0)) {
        ch = '\'';
    } else {
        return V380_XML_E_SYNTAX; /* unknown / external entity forbidden */
    }
    if ((*dst_len + 1u) >= dst_cap) {
        return V380_XML_E_LIMIT;
    }
    dst[*dst_len] = ch;
    (*dst_len)++;
    return V380_XML_OK;
}

/* Parses a quoted attribute value ("..." or '...') with entity decoding. */
static v380_xml_err read_attr_value(v380_xml_parser *p, char *dst,
                                    size_t dst_cap)
{
    if (!V380_ASSERT((p != NULL) && (dst != NULL)) ||
        !V380_ASSERT(dst_cap > 0u)) {
        return V380_XML_E_PARAM;
    }
    if ((p->pos >= p->len) ||
        ((p->src[p->pos] != '"') && (p->src[p->pos] != '\''))) {
        return V380_XML_E_SYNTAX;
    }
    char quote = p->src[p->pos++];
    size_t out_len = 0u;
    while (p->pos < p->len) {
        char c = p->src[p->pos];
        if ((c == '\0') || (c == '<')) {
            return V380_XML_E_SYNTAX;
        }
        p->pos++;
        if (c == quote) {
            dst[out_len] = '\0';
            return V380_XML_OK;
        }
        if (c == '&') {
            v380_xml_err rc = decode_entity(p, dst, dst_cap, &out_len);
            if (rc != V380_XML_OK) {
                return rc;
            }
            continue;
        }
        if ((out_len + 1u) >= dst_cap) {
            return V380_XML_E_LIMIT;
        }
        dst[out_len++] = c;
    }
    return V380_XML_E_SYNTAX; /* unclosed quote */
}

/* Skips a comment ("<!-- ... -->") starting right after "<!". Every other
 * "<!" construct (DOCTYPE, ENTITY, ATTLIST, CDATA) is rejected explicitly. */
static v380_xml_err skip_bang(v380_xml_parser *p)
{
    if (!V380_ASSERT(p != NULL)) {
        return V380_XML_E_PARAM;
    }
    if (((p->len - p->pos) < 2u) || (p->src[p->pos] != '-') ||
        (p->src[p->pos + 1u] != '-')) {
        return V380_XML_E_DTD;
    }
    p->pos += 2u;
    while ((p->pos + 2u) < p->len) {
        if (p->src[p->pos] == '\0') {
            return V380_XML_E_SYNTAX;
        }
        if ((p->src[p->pos] == '-') && (p->src[p->pos + 1u] == '-')) {
            if (p->src[p->pos + 2u] != '>') {
                return V380_XML_E_SYNTAX; /* "--" forbidden inside comment */
            }
            p->pos += 3u;
            return V380_XML_OK;
        }
        p->pos++;
    }
    return V380_XML_E_SYNTAX;
}

/* Skips a processing instruction ("<?xml ... ?>") starting right after "<?". */
static v380_xml_err skip_pi(v380_xml_parser *p)
{
    if (!V380_ASSERT(p != NULL)) {
        return V380_XML_E_PARAM;
    }
    while ((p->pos + 1u) < p->len) {
        if (p->src[p->pos] == '\0') {
            return V380_XML_E_SYNTAX;
        }
        if ((p->src[p->pos] == '?') && (p->src[p->pos + 1u] == '>')) {
            p->pos += 2u;
            return V380_XML_OK;
        }
        p->pos++;
    }
    return V380_XML_E_SYNTAX;
}

/* Parses one "name = value" attribute into *a. */
static v380_xml_err parse_attr(v380_xml_parser *p, v380_xml_attr_t *a)
{
    if (!V380_ASSERT(p != NULL) || !V380_ASSERT(a != NULL)) {
        return V380_XML_E_PARAM;
    }
    v380_xml_err rc = read_name(p, a->name);
    if (rc != V380_XML_OK) {
        return rc;
    }
    skip_ws(p);
    if ((p->pos >= p->len) || (p->src[p->pos] != '=')) {
        return V380_XML_E_SYNTAX;
    }
    p->pos++;
    skip_ws(p);
    return read_attr_value(p, a->value, sizeof(a->value));
}

/* Parses an opening or self-closing tag starting right after '<'. */
static v380_xml_err parse_start_tag(v380_xml_parser *p, v380_xml_token *out)
{
    if (!V380_ASSERT(p != NULL) || !V380_ASSERT(out != NULL)) {
        return V380_XML_E_PARAM;
    }
    if (p->root_closed) {
        return V380_XML_E_SYNTAX; /* content after the root element */
    }
    if (p->depth >= (size_t)V380_XML_MAX_DEPTH) {
        return V380_XML_E_LIMIT;
    }
    v380_xml_err rc = read_name(p, out->name);
    if (rc != V380_XML_OK) {
        return rc;
    }
    for (size_t step = 0u; step <= (size_t)V380_XML_MAX_ATTRS; step++) {
        skip_ws(p);
        if (p->pos >= p->len) {
            return V380_XML_E_SYNTAX;
        }
        if (p->src[p->pos] == '>') {
            p->pos++;
            break;
        }
        if ((p->src[p->pos] == '/') && ((p->pos + 1u) < p->len) &&
            (p->src[p->pos + 1u] == '>')) {
            p->pos += 2u;
            out->self_closing = true;
            break;
        }
        if (out->attr_count >= (size_t)V380_XML_MAX_ATTRS) {
            return V380_XML_E_LIMIT;
        }
        rc = parse_attr(p, &out->attrs[out->attr_count]);
        if (rc != V380_XML_OK) {
            return rc;
        }
        out->attr_count++;
    }
    p->saw_root = true;
    out->kind = V380_XML_TOK_START;
    out->depth = p->depth + 1u;
    if (out->self_closing) {
        if (p->depth == 0u) {
            p->root_closed = true;
        }
        return V380_XML_OK;
    }
    (void)memcpy(p->stack[p->depth], out->name, sizeof(out->name));
    p->depth++;
    return V380_XML_OK;
}

/* Parses a closing tag starting right after "</". */
static v380_xml_err parse_end_tag(v380_xml_parser *p, v380_xml_token *out)
{
    if (!V380_ASSERT((p != NULL) && (out != NULL))) {
        return V380_XML_E_PARAM;
    }
    if (p->depth == 0u) {
        return V380_XML_E_SYNTAX;
    }
    v380_xml_err rc = read_name(p, out->name);
    if (rc != V380_XML_OK) {
        return rc;
    }
    skip_ws(p);
    if ((p->pos >= p->len) || (p->src[p->pos] != '>')) {
        return V380_XML_E_SYNTAX;
    }
    p->pos++;
    if (strcmp(p->stack[p->depth - 1u], out->name) != 0) {
        return V380_XML_E_SYNTAX;
    }
    out->kind = V380_XML_TOK_END;
    out->depth = p->depth;
    p->depth--;
    if (p->depth == 0u) {
        p->root_closed = true;
    }
    return V380_XML_OK;
}

/* Reads decoded text between tags up to '<' (bounded to V380_XML_MAX_TEXT). */
static v380_xml_err parse_text(v380_xml_parser *p, v380_xml_token *out)
{
    if (!V380_ASSERT((p != NULL) && (out != NULL))) {
        return V380_XML_E_PARAM;
    }
    size_t out_len = 0u;
    while ((p->pos < p->len) && (p->src[p->pos] != '<')) {
        char c = p->src[p->pos++];
        if (c == '\0') {
            return V380_XML_E_SYNTAX;
        }
        if (c == '&') {
            v380_xml_err rc =
                decode_entity(p, out->text, sizeof(out->text), &out_len);
            if (rc != V380_XML_OK) {
                return rc;
            }
            continue;
        }
        if ((out_len + 1u) >= sizeof(out->text)) {
            return V380_XML_E_LIMIT;
        }
        out->text[out_len++] = c;
    }
    out->text[out_len] = '\0';
    out->text_len = out_len;
    out->kind = V380_XML_TOK_TEXT;
    out->depth = p->depth;
    return V380_XML_OK;
}

v380_xml_err v380_xml_next(v380_xml_parser *p, v380_xml_token *out)
{
    if (!V380_ASSERT(p != NULL) || !V380_ASSERT(out != NULL) ||
        !V380_ASSERT((p->src != NULL) || (p->len == 0u))) {
        return V380_XML_E_PARAM;
    }
    (void)memset(out, 0, sizeof(*out));
    for (size_t step = 0u; step <= p->len; step++) {
        if (p->depth == 0u) {
            skip_ws(p);
        }
        if (p->pos >= p->len) {
            if (!p->saw_root || (p->depth != 0u)) {
                return V380_XML_E_SYNTAX;
            }
            out->kind = V380_XML_TOK_EOF;
            return V380_XML_OK;
        }
        if (p->src[p->pos] == '\0') {
            return V380_XML_E_SYNTAX;
        }
        if (p->src[p->pos] != '<') {
            if (p->depth == 0u) {
                return V380_XML_E_SYNTAX; /* text outside root element */
            }
            return parse_text(p, out);
        }
        p->pos++; /* consume '<' */
        if (p->pos >= p->len) {
            return V380_XML_E_SYNTAX;
        }
        char next = p->src[p->pos];
        if (next == '!') {
            p->pos++;
            v380_xml_err rc = skip_bang(p);
            if (rc != V380_XML_OK) {
                return rc;
            }
            continue;
        }
        if (next == '?') {
            p->pos++;
            v380_xml_err rc = skip_pi(p);
            if (rc != V380_XML_OK) {
                return rc;
            }
            continue;
        }
        if (next == '/') {
            p->pos++;
            return parse_end_tag(p, out);
        }
        return parse_start_tag(p, out);
    }
    return V380_XML_E_SYNTAX;
}

bool v380_xml_escape(const char *src, char *dst, size_t dst_cap,
                     size_t *out_len)
{
    if (!V380_ASSERT((src != NULL) && (dst != NULL) && (out_len != NULL)) ||
        !V380_ASSERT(dst_cap > 0u)) {
        return false;
    }
    size_t n = 0u;
    size_t slen = strlen(src);
    for (size_t i = 0u; i < slen; i++) {
        const char *rep = NULL;
        size_t rlen = 1u;
        char c = src[i];
        if (c == '<') {
            rep = "&lt;";
            rlen = 4u;
        } else if (c == '>') {
            rep = "&gt;";
            rlen = 4u;
        } else if (c == '&') {
            rep = "&amp;";
            rlen = 5u;
        } else if (c == '"') {
            rep = "&quot;";
            rlen = 6u;
        } else if (c == '\'') {
            rep = "&apos;";
            rlen = 6u;
        }
        if ((n + rlen) >= dst_cap) {
            return false;
        }
        if (rep != NULL) {
            (void)memcpy(dst + n, rep, rlen);
        } else {
            dst[n] = c;
        }
        n += rlen;
    }
    dst[n] = '\0';
    *out_len = n;
    return true;
}
