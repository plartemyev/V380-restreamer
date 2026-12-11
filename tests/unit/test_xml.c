/* SPDX-License-Identifier: GPL-2.0-only */

/* Unit tests for the bounded iterative XML tokenizer (PLAN.md 12.2, 17). */

#include "test_util.h"
#include "v380/xml.h"

#include <stdio.h>
#include <string.h>

static int valid_soap_and_entities(void)
{
    static const char doc[] =
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n"
        "<!-- comment -->\n"
        "<s:Envelope xmlns:s=\"http://www.w3.org/2003/05/soap-envelope\">\n"
        "  <s:Body><t:Move x=\"-0.5\" y=\"0.25\">a&amp;b&lt;&#65;&#x42;</t:Move>"
        "<t:Empty a='1'/></s:Body>\n"
        "</s:Envelope>\n";
    v380_xml_parser p;
    v380_xml_token tok;
    v380_xml_init(&p, doc, strlen(doc));
    CHECK(v380_xml_next(&p, &tok) == V380_XML_OK);
    CHECK((tok.kind == V380_XML_TOK_START) && (tok.depth == 1u));
    CHECK(strcmp(v380_xml_local_name(tok.name), "Envelope") == 0);
    /* Whitespace text inside Envelope, then Body. */
    CHECK(v380_xml_next(&p, &tok) == V380_XML_OK);
    CHECK(tok.kind == V380_XML_TOK_TEXT);
    CHECK(v380_xml_next(&p, &tok) == V380_XML_OK);
    CHECK((tok.kind == V380_XML_TOK_START) && (tok.depth == 2u));
    CHECK(strcmp(v380_xml_local_name(tok.name), "Body") == 0);
    CHECK(v380_xml_next(&p, &tok) == V380_XML_OK);
    CHECK((tok.kind == V380_XML_TOK_START) && (tok.depth == 3u));
    CHECK(strcmp(v380_xml_attr(&tok, "x"), "-0.5") == 0);
    CHECK(strcmp(v380_xml_attr(&tok, "y"), "0.25") == 0);
    CHECK(v380_xml_next(&p, &tok) == V380_XML_OK);
    CHECK((tok.kind == V380_XML_TOK_TEXT) &&
          (strcmp(tok.text, "a&b<AB") == 0));
    CHECK(v380_xml_next(&p, &tok) == V380_XML_OK);
    CHECK(tok.kind == V380_XML_TOK_END);
    CHECK(v380_xml_next(&p, &tok) == V380_XML_OK);
    CHECK((tok.kind == V380_XML_TOK_START) && tok.self_closing &&
          (strcmp(v380_xml_attr(&tok, "a"), "1") == 0));
    /* Close Body, whitespace, close Envelope, EOF. */
    CHECK(v380_xml_next(&p, &tok) == V380_XML_OK);
    CHECK(tok.kind == V380_XML_TOK_END);
    CHECK(v380_xml_next(&p, &tok) == V380_XML_OK);
    CHECK(tok.kind == V380_XML_TOK_TEXT);
    CHECK(v380_xml_next(&p, &tok) == V380_XML_OK);
    CHECK(tok.kind == V380_XML_TOK_END);
    CHECK(v380_xml_next(&p, &tok) == V380_XML_OK);
    CHECK(tok.kind == V380_XML_TOK_EOF);
    return 0;
}

static v380_xml_err drain_all(const char *s, size_t n)
{
    v380_xml_parser p;
    v380_xml_token tok;
    v380_xml_init(&p, s, n);
    for (size_t i = 0u; i <= n + 4u; i++) {
        v380_xml_err rc = v380_xml_next(&p, &tok);
        if (rc != V380_XML_OK) {
            return rc;
        }
        if (tok.kind == V380_XML_TOK_EOF) {
            return V380_XML_OK;
        }
    }
    return V380_XML_E_LIMIT;
}

static int rejects_dtd_and_entities(void)
{
    static const char dtd[] =
        "<!DOCTYPE foo [<!ENTITY xxe SYSTEM \"file:///etc/passwd\">]>"
        "<a/>" ;
    static const char custom_ent[] = "<a>&xxe;</a>";
    static const char nul_ref[] = "<a>&#0;</a>";
    static const char mismatch[] = "<a><b></a></b>";
    static const char unclosed[] = "<a><b/>";
    static const char two_roots[] = "<a/><b/>";
    static const char raw_nul[] = "<a>\0</a>";
    CHECK(drain_all(dtd, strlen(dtd)) == V380_XML_E_DTD);
    CHECK(drain_all(custom_ent, strlen(custom_ent)) == V380_XML_E_SYNTAX);
    CHECK(drain_all(nul_ref, strlen(nul_ref)) == V380_XML_E_SYNTAX);
    CHECK(drain_all(mismatch, strlen(mismatch)) == V380_XML_E_SYNTAX);
    CHECK(drain_all(unclosed, strlen(unclosed)) == V380_XML_E_SYNTAX);
    CHECK(drain_all(two_roots, strlen(two_roots)) == V380_XML_E_SYNTAX);
    CHECK(drain_all(raw_nul, sizeof(raw_nul) - 1u) == V380_XML_E_SYNTAX);
    return 0;
}

static int enforces_limits(void)
{
    /* Depth > 32 rejected. */
    char deep[512];
    size_t pos = 0u;
    for (unsigned i = 0u; i <= V380_XML_MAX_DEPTH; i++) {
        pos += (size_t)snprintf(deep + pos, sizeof(deep) - pos, "<a>");
    }
    for (unsigned i = 0u; i <= V380_XML_MAX_DEPTH; i++) {
        pos += (size_t)snprintf(deep + pos, sizeof(deep) - pos, "</a>");
    }
    CHECK(drain_all(deep, pos) == V380_XML_E_LIMIT);

    /* Element name > 128 rejected. */
    char longname[256];
    longname[0] = '<';
    (void)memset(longname + 1, 'a', V380_XML_MAX_NAME + 1u);
    longname[V380_XML_MAX_NAME + 2u] = '/';
    longname[V380_XML_MAX_NAME + 3u] = '>';
    CHECK(drain_all(longname, V380_XML_MAX_NAME + 4u) == V380_XML_E_LIMIT);

    /* Attribute count > 16 rejected. */
    char many[512];
    pos = (size_t)snprintf(many, sizeof(many), "<a");
    for (unsigned i = 0u; i <= V380_XML_MAX_ATTRS; i++) {
        pos += (size_t)snprintf(many + pos, sizeof(many) - pos, " k%u=\"1\"", i);
    }
    pos += (size_t)snprintf(many + pos, sizeof(many) - pos, "/>");
    CHECK(drain_all(many, pos) == V380_XML_E_LIMIT);

    /* Text > 4096 rejected. */
    char big[V380_XML_MAX_TEXT + 32u];
    (void)memcpy(big, "<a>", 3u);
    (void)memset(big + 3u, 'x', V380_XML_MAX_TEXT + 2u);
    (void)memcpy(big + 3u + V380_XML_MAX_TEXT + 2u, "</a>", 4u);
    CHECK(drain_all(big, 3u + V380_XML_MAX_TEXT + 2u + 4u) == V380_XML_E_LIMIT);

    /* Escape helper. */
    char esc[64];
    size_t elen = 0u;
    CHECK(v380_xml_escape("<a&\"'>", esc, sizeof(esc), &elen));
    CHECK(strcmp(esc, "&lt;a&amp;&quot;&apos;&gt;") == 0);
    CHECK(elen == strlen(esc));
    return 0;
}

int main(void)
{
    RUN(valid_soap_and_entities);
    RUN(rejects_dtd_and_entities);
    RUN(enforces_limits);
    return test_report();
}
