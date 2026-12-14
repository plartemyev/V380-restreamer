/* SPDX-License-Identifier: GPL-2.0-only */

/* Prelogin unit tests (PLAN.md sections 8, 17; docs/PROTOCOL.md section 4):
 * cmd 377 request layout, cmd 477 response parsing, and result codes. All
 * inputs are synthetic; no real device data. */

#include "test_util.h"
#include "v380/endian.h"
#include "v380/prelogin.h"

#include <string.h>

static int request_layout(void)
{
    uint8_t req[V380_PRELOGIN_REQ_SIZE];
    (void)memset(req, 0xa5, sizeof(req)); /* catch missed zeroing */
    CHECK(v380_prelogin_build_request(12345u, 0xaabbccddu, req) ==
          V380_PRELOGIN_E_OK);
    CHECK(v380_rd_le32(req + 0) == 377u);
    CHECK(v380_rd_le32(req + 4) == 12345u);
    CHECK(v380_rd_le32(req + 8) == 0xaabbccddu);
    /* Padding to the end. */
    for (size_t i = 12; i < V380_PRELOGIN_REQ_SIZE; i++) {
        CHECK(req[i] == 0);
    }

    /* Parameter validation. */
    CHECK(v380_prelogin_build_request(1u, 2u, NULL) ==
          V380_PRELOGIN_E_PARAM);
    return 0;
}

static int response_parse(void)
{
    uint8_t r[V380_PRELOGIN_RESP_SIZE];
    (void)memset(r, 0, sizeof(r));
    v380_wr_le32(r + 0, 477u);
    v380_wr_le32(r + 4, V380_PRELOGIN_RESULT_OK);
    uint32_t result = 0;
    CHECK(v380_prelogin_parse_response(r, &result) == V380_PRELOGIN_E_OK);
    CHECK(result == V380_PRELOGIN_RESULT_OK);

    /* Reserved bytes are ignored. */
    v380_wr_le32(r + 8, 0xdeadbeefu);
    CHECK(v380_prelogin_parse_response(r, &result) == V380_PRELOGIN_E_OK);

    /* A failure result is parsed, not rejected: classification is the
     * caller's decision. */
    v380_wr_le32(r + 4, 1002u);
    CHECK(v380_prelogin_parse_response(r, &result) == V380_PRELOGIN_E_OK);
    CHECK(result == 1002u);

    /* Wrong command is a parse error, not a garbage response. */
    v380_wr_le32(r + 0, 478u);
    CHECK(v380_prelogin_parse_response(r, &result) ==
          V380_PRELOGIN_E_PARSE);
    v380_wr_le32(r + 0, 477u);
    CHECK(v380_prelogin_parse_response(NULL, &result) ==
          V380_PRELOGIN_E_PARAM);
    CHECK(v380_prelogin_parse_response(r, NULL) == V380_PRELOGIN_E_PARAM);
    return 0;
}

static int heartbeat_layout(void)
{
    uint8_t hb[V380_PRELOGIN_CTRL_FRAME_SIZE];
    (void)memset(hb, 0xa5, sizeof(hb));
    v380_prelogin_build_heartbeat(hb);
    CHECK(hb[0] == 0xbcu);
    for (size_t i = 1; i < sizeof(hb); i++) {
        CHECK(hb[i] == 0u);
    }
    return 0;
}

int main(void)
{
    RUN(request_layout);
    RUN(response_parse);
    RUN(heartbeat_layout);
    return test_report();
}
