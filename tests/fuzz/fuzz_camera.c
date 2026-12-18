/* SPDX-License-Identifier: GPL-2.0-only */

/* libFuzzer harness for the camera handshake response parsers (PLAN.md
 * sections 3, 4, 5, 16, and 17): cmd 1168 (256 bytes), cmd 477 (16 bytes)
 * and cmd 401 (32 bytes, optional 6-byte zero ack). The input is split into
 * fixed offsets so mutations can reach all three parsers independently. All
 * inputs are synthetic; no real camera data is committed. Harness code is
 * exempt from the Power-of-Ten service rules. */

#include "v380/auth.h"
#include "v380/media_login.h"
#include "v380/prelogin.h"

#include <stddef.h>
#include <stdint.h>
#include <string.h>

#define FUZZ_AUTH_OFF 0u
#define FUZZ_PRE_OFF 256u
#define FUZZ_MEDIA_OFF (FUZZ_PRE_OFF + 16u)
#define FUZZ_RAW_SIZE (FUZZ_MEDIA_OFF + V380_MEDIA_MAX_RX)
#define FUZZ_MEDIA_BUF (FUZZ_RAW_SIZE - FUZZ_MEDIA_OFF)

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    if (data == NULL) {
        return 0;
    }
    static uint8_t raw[FUZZ_RAW_SIZE];
    (void)memset(raw, 0, sizeof(raw));
    size_t n = (size < sizeof(raw)) ? size : sizeof(raw);
    if (n > 0u) {
        (void)memcpy(raw, data, n);
    }

    v380_auth_response auth;
    if (v380_auth_parse_response(raw + FUZZ_AUTH_OFF, &auth) ==
        V380_AUTH_E_OK) {
        v380_auth_class cls = v380_auth_classify(auth.result);
        (void)v380_auth_class_name(cls);
    }

    uint32_t result = 0u;
    (void)v380_prelogin_parse_response(raw + FUZZ_PRE_OFF, &result);

    for (size_t len = 0u; len <= (size_t)V380_MEDIA_MAX_RX; len++) {
        v380_media_response resp;
        size_t consumed = 0u;
        (void)v380_media_parse_response(raw + FUZZ_MEDIA_OFF, len, &resp,
                                        &consumed);
    }
    return 0;
}
