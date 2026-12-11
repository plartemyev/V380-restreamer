/* SPDX-License-Identifier: GPL-2.0-only */

/* libFuzzer harness for the strict INI-subset config and password-file parser
 * (PLAN.md sections 13.1, 16, and 17, M8). Uses v380_config_parse_mem() so
 * fuzzing runs entirely in memory without touching the filesystem. */

#include "v380/config.h"

#include <stddef.h>
#include <stdint.h>
#include <string.h>

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    if (size > 65536u) {
        size = 65536u;
    }
    v380_config cfg;
    char err[V380_CONFIG_ERROR_MAX];
    /* Split optional synthetic password bytes behind a 0x1e separator so both
     * the INI parser and password-file decoder are fuzzed in one pass. */
    const uint8_t *sep =
        (size > 0u) ? memchr(data, 0x1e, size) : NULL;
    const char *cfg_buf = (const char *)data;
    size_t cfg_len = size;
    const char *pw_buf = "s3cr3t\n";
    size_t pw_len = 7u;
    if (sep != NULL) {
        cfg_len = (size_t)(sep - data);
        pw_buf = (const char *)(sep + 1);
        pw_len = size - cfg_len - 1u;
    }
    (void)v380_config_parse_mem(cfg_buf, cfg_len, pw_buf, pw_len, &cfg, err,
                                sizeof(err));
    v380_config_zero(&cfg);
    return 0;
}
