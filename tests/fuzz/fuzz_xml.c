/* SPDX-License-Identifier: GPL-2.0-only */

/* libFuzzer harness for the bounded XML tokenizer and ONVIF SOAP 1.2 handler
 * (PLAN.md sections 12.2, 16, and 17, M7). Feeds arbitrary bytes through both
 * v380_xml_next() and v380_onvif_handle(). */

#include "v380/onvif.h"
#include "v380/xml.h"

#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

static char g_out[16384];

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    if (size > 65536u) {
        size = 65536u;
    }
    v380_xml_parser p;
    v380_xml_token tok;
    v380_xml_init(&p, (const char *)data, size);
    for (size_t i = 0u; i <= size + 2u; i++) {
        v380_xml_err rc = v380_xml_next(&p, &tok);
        if ((rc != V380_XML_OK) || (tok.kind == V380_XML_TOK_EOF)) {
            break;
        }
    }

    v380_camera_config cfg;
    v380_camera cam;
    (void)memset(&cfg, 0, sizeof(cfg));
    (void)memset(&cam, 0, sizeof(cam));
    (void)snprintf(cfg.name, sizeof(cfg.name), "front");
    cfg.id = 12345u;
    cfg.has_stream[V380_STREAM_SD] = true;
    cfg.audio = true;
    cam.cfg = &cfg;
    cam.ptz_cap = true;
    cam.streams[V380_STREAM_SD].configured = true;
    cam.streams[V380_STREAM_SD].audio_enabled = true;

    v380_onvif_ctx ctx = {
        .cams = &cam,
        .cam_count = 1u,
        .host = "192.0.2.1",
        .http_port = 8080u,
        .rtsp_port = 8554u,
        .version = "0.1.0",
        .service = (v380_onvif_service)(size % 3u),
    };
    size_t out_len = 0u;
    unsigned status = 0u;
    (void)v380_onvif_handle(&ctx, (const char *)data, size, g_out,
                            sizeof(g_out), &out_len, &status);
    return 0;
}
