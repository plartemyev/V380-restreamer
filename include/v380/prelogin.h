/* SPDX-License-Identifier: GPL-2.0-only */

/* Prelogin: cmd 377 request / cmd 477 response (docs/PROTOCOL.md section 4,
 * PLAN.md section 8 step 3). The exchange runs on its own TCP connection
 * after a successful auth and is closed before the media login. Like auth,
 * this module performs no I/O; the camera state machine drives it. */

#ifndef V380_PRELOGIN_H
#define V380_PRELOGIN_H

#include <stdint.h>

#define V380_PRELOGIN_REQ_SIZE 256
#define V380_PRELOGIN_RESP_SIZE 16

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

#endif /* V380_PRELOGIN_H */
