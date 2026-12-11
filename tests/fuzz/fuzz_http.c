/* SPDX-License-Identifier: GPL-2.0-only */

/* libFuzzer harness for the HTTP/1.1 request head parser (PLAN.md sections
 * 12.1, 16, and 17, M7). */

#include "v380/http.h"

#include <stddef.h>
#include <stdint.h>

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    if (size > 16384u) {
        size = 16384u;
    }
    v380_http_req req;
    (void)v380_http_parse_head((const char *)data, size, &req);
    return 0;
}
