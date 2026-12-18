/* SPDX-License-Identifier: GPL-2.0-only */

/* Structured key=value logging to stderr (PLAN.md section 15). */

#ifndef V380_LOG_H
#define V380_LOG_H

#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>

typedef enum {
    V380_LOG_DEBUG = 0,
    V380_LOG_INFO = 1,
    V380_LOG_WARN = 2,
    V380_LOG_ERROR = 3,
} v380_log_level;

#if defined(__GNUC__)
#define V380_PRINTF_FMT(a, b) __attribute__((format(printf, a, b)))
#else
#define V380_PRINTF_FMT(a, b)
#endif

/* Makes the default stderr sink non-blocking so a full journald pipe drops
 * lines (counted by v380_log_dropped_count) instead of stalling the reactor.
 * Returns 0 or a negative errno. */
[[nodiscard]] int v380_log_init(void);
void v380_log_set_level(v380_log_level level);
void v380_log_set_sink(FILE *sink);
uint64_t v380_log_dropped_count(void);

/* Exact match against "debug", "info", "warn", "error". */
[[nodiscard]] bool v380_log_parse_level(const char *text, v380_log_level *out);
const char *v380_log_level_name(v380_log_level level);

/* Emits one line: ts=<iso8601> level=<l> component=<c> event=<e> [fields].
 * The fields argument is key=value pairs already formatted by the caller.
 * Identical component/event/fields keys are rate-limited to one line per
 * second; the next emitted line carries any suppressed count. */
void v380_log(v380_log_level level, const char *component, const char *event,
              const char *fmt, ...) V380_PRINTF_FMT(4, 5);

/* Low-level single-line sink writer. It performs no level filtering and no
 * assertions, so the assertion facility can use it without creating a
 * recursive call graph (rule 1). component, event and fields are optional;
 * it applies the same per-key rate limit as v380_log(). */
void v380_log_emit(v380_log_level level, const char *component,
                   const char *event, const char *fields);

#endif /* V380_LOG_H */
