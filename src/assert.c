/* SPDX-License-Identifier: GPL-2.0-only */

#include "v380/assert.h"

#include "v380/log.h"

#include <stdio.h>
#include <stdlib.h>

/* This function deliberately contains no V380_ASSERT calls: an assertion
 * facility that asserts about itself would form a recursive call graph
 * (rule 1). It also calls the bottom-level v380_log_emit() rather than
 * v380_log(), which keeps the call graph acyclic. Parameters are supplied by
 * the macro as __FILE__, __LINE__ and #cond, so malformed input is a
 * programming error handled by returning false without logging. */
bool v380_assert_fail(const char *file, int line, const char *cond)
{
    if ((file == NULL) || (cond == NULL)) {
        return false;
    }
    char fields[256];
    (void)snprintf(fields, sizeof(fields), "file=%s line=%d cond=%s", file,
                   line, cond);
    v380_log_emit(V380_LOG_ERROR, "core", "assert_failed", fields);
#ifdef V380_ASSERT_ABORT
    /* Debug and fuzz builds fail loudly after logging: an invariant
     * violation must stop the process, not be recovered from silently. */
    (void)abort();
#endif
    return false;
}
