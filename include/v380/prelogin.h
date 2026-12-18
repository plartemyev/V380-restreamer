/* SPDX-License-Identifier: GPL-2.0-only */

/* Prelogin: cmd 377 request / cmd 477 response (docs/PROTOCOL.md section 4,
 * prelogin). The exchange runs on its own TCP connection
 * after a successful auth; that connection then stays open for the live
 * session as the control channel and carries only the 0xbc heartbeat. Like
 * auth, this module performs no I/O; the camera state machine drives it. */

#ifndef V380_PRELOGIN_H
#define V380_PRELOGIN_H

#include <stddef.h>
#include <stdint.h>

#define V380_PRELOGIN_REQ_SIZE 256
#define V380_PRELOGIN_RESP_SIZE 16
/* Control-channel heartbeat frame: 0xbc followed by 15 zero bytes. */
#define V380_PRELOGIN_CTRL_FRAME_SIZE ((size_t)16u)

/* Result codes (docs/PROTOCOL.md section 4). */
#define V380_PRELOGIN_RESULT_OK 1001u

typedef enum {
    V380_PRELOGIN_E_OK = 0,
    V380_PRELOGIN_E_PARAM,
    V380_PRELOGIN_E_PARSE /* response does not start with cmd 477 */
} v380_prelogin_err;

/* Lays out the 256-byte cmd 377 request: device id at +4, auth ticket at +8
 * (the opaque ticket returned by cmd 1168), zero padding to the end. */
[[nodiscard]] v380_prelogin_err v380_prelogin_build_request(
    uint32_t device_id, uint32_t ticket,
    uint8_t out[V380_PRELOGIN_REQ_SIZE]);

/* Parses the 16-byte cmd 477 response; *result receives the login result.
 * Fails with V380_PRELOGIN_E_PARSE when the leading command is not 477. */
[[nodiscard]] v380_prelogin_err v380_prelogin_parse_response(
    const uint8_t in[V380_PRELOGIN_RESP_SIZE], uint32_t *result);

/* Copies the constant 16-byte control-channel heartbeat onto out. */
void v380_prelogin_build_heartbeat(uint8_t out[V380_PRELOGIN_CTRL_FRAME_SIZE]);

#endif /* V380_PRELOGIN_H */
