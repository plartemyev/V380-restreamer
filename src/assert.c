/* SPDX-License-Identifier: GPL-2.0-only */

#include "v380/assert.h"

#include "v380/log.h"

bool v380_assert_fail(const char *file, int line, const char *cond)
{
    v380_log(V380_LOG_ERROR, "core", "assert_failed", "file=%s line=%d cond=%s",
             file, line, cond);
    return false;
}
