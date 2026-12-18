/* SPDX-License-Identifier: GPL-2.0-only */

/* Bounded, zero-allocation iterative XML tokenizer for ONVIF SOAP 1.2
 *. Enforces depth 32, element/attribute name length
 * 128, attribute count 16, and text length 4 KiB; rejects DTD/ENTITY
 * declarations, external entities, unknown entity references, and NUL bytes. */

#ifndef V380_XML_H
#define V380_XML_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#define V380_XML_MAX_DEPTH ((size_t)32u)
#define V380_XML_MAX_NAME ((size_t)128u)
#define V380_XML_MAX_ATTRS ((size_t)16u)
#define V380_XML_MAX_ATTR_VAL 256u
#define V380_XML_MAX_TEXT 4096u

typedef enum {
    V380_XML_OK = 0,
    V380_XML_E_PARAM,
    V380_XML_E_SYNTAX, /* malformed tag, mismatched close, NUL, bad entity */
    V380_XML_E_DTD,    /* forbidden DOCTYPE / ENTITY / markup declaration */
    V380_XML_E_LIMIT   /* depth, name, attribute count, or text bound hit */
} v380_xml_err;

typedef enum {
    V380_XML_TOK_EOF = 0,
    V380_XML_TOK_START, /* <name attr="val"> or <name.../> */
    V380_XML_TOK_END,   /* </name> */
    V380_XML_TOK_TEXT   /* decoded character data inside an element */
} v380_xml_tok_kind;

typedef struct {
    char name[V380_XML_MAX_NAME + 1];
    char value[V380_XML_MAX_ATTR_VAL + 1];
} v380_xml_attr_t;

typedef struct {
    v380_xml_tok_kind kind;
    bool self_closing; /* true for <name.../> */
    size_t depth;      /* nesting depth of this element/text (root = 1) */
    char name[V380_XML_MAX_NAME + 1];
    v380_xml_attr_t attrs[V380_XML_MAX_ATTRS];
    size_t attr_count;
    char text[V380_XML_MAX_TEXT + 1];
    size_t text_len;
} v380_xml_token;

typedef struct {
    const char *src;
    size_t len;
    size_t pos;
    size_t depth;
    bool saw_root;
    bool root_closed;
    char stack[V380_XML_MAX_DEPTH][V380_XML_MAX_NAME + 1];
} v380_xml_parser;

/* Initializes p over the byte buffer src[0..len). Caller retains ownership. */
void v380_xml_init(v380_xml_parser *p, const char *src, size_t len);

/* Advances to the next token. Returns V380_XML_OK with out->kind == EOF at
 * the clean end of a well-formed document, or an explicit error enum. */
[[nodiscard]] v380_xml_err v380_xml_next(v380_xml_parser *p,
                                         v380_xml_token *out);

/* Returns the local name after any namespace prefix ("ns:Foo" -> "Foo"). */
const char *v380_xml_local_name(const char *qname);

/* Looks up an attribute by local name on a START token; NULL if absent. */
const char *v380_xml_attr(const v380_xml_token *tok, const char *local_name);

/* Escapes XML special characters (<, >, &, ", ') into dst[0..dst_cap). */
[[nodiscard]] bool v380_xml_escape(const char *src, char *dst, size_t dst_cap,
                                   size_t *out_len);

#endif /* V380_XML_H */
