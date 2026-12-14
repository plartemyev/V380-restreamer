/* SPDX-License-Identifier: GPL-2.0-only */

/* Prelogin packet layer (docs/PROTOCOL.md section 4): the 256-byte cmd 377
 * request, the 16-byte cmd 477 response, and the constant control-channel
 * heartbeat sent on that connection afterwards. Field layouts are the
 * normative notes; nothing here touches sockets or timers. */

#include "v380/prelogin.h"

#include "v380/assert.h"
#include "v380/endian.h"

#include <string.h>

v380_prelogin_err v380_prelogin_build_request(
    uint32_t device_id, uint32_t ticket, uint8_t out[V380_PRELOGIN_REQ_SIZE])
{
    if (!V380_ASSERT(out != NULL)) {
        return V380_PRELOGIN_E_PARAM;
    }
    (void)memset(out, 0, V380_PRELOGIN_REQ_SIZE);
    v380_wr_le32(out + 0, 377u);
    v380_wr_le32(out + 4, device_id);
    v380_wr_le32(out + 8, ticket);
    return V380_PRELOGIN_E_OK;
}

v380_prelogin_err v380_prelogin_parse_response(
    const uint8_t in[V380_PRELOGIN_RESP_SIZE], uint32_t *result)
{
    if (!V380_ASSERT(in != NULL) || !V380_ASSERT(result != NULL)) {
        return V380_PRELOGIN_E_PARAM;
    }
    if (v380_rd_le32(in + 0) != 477u) {
        return V380_PRELOGIN_E_PARSE;
    }
    *result = v380_rd_le32(in + 4);
    return V380_PRELOGIN_E_OK;
}

void v380_prelogin_build_heartbeat(uint8_t out[V380_PRELOGIN_CTRL_FRAME_SIZE])
{
    static const uint8_t heartbeat[V380_PRELOGIN_CTRL_FRAME_SIZE] = {
        0xbc, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    };
    if (!V380_ASSERT(out != NULL)) {
        return;
    }
    (void)memcpy(out, heartbeat, sizeof(heartbeat));
}
