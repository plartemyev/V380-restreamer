/* SPDX-License-Identifier: GPL-2.0-only */

#include "v380/assert.h"
#include "v380/log.h"

#include <stdarg.h>
#include <string.h>
#include <time.h>

#define V380_LOG_FIELDS_MAX 512

static const char *const v380_log_names[] = { "debug", "info", "warn",
                                              "error" };

/* Startup/configuration state. The PLAN.md section 16.1 rule 6 exception
 * documents this as the second allowed process-wide state next to the single
 * service instance: the level is set once at startup, the sink is the test
 * hook. */
static v380_log_level v380_log_cur_level = V380_LOG_INFO;
static FILE *v380_log_sink = NULL;

void v380_log_set_level(v380_log_level level)
{
    if (V380_ASSERT((level >= V380_LOG_DEBUG) && (level <= V380_LOG_ERROR))) {
        v380_log_cur_level = level;
    }
}

void v380_log_set_sink(FILE *sink)
{
    /* NULL restores the default stderr sink (used by tests). */
    v380_log_sink = sink;
}

bool v380_log_parse_level(const char *text, v380_log_level *out)
{
    if ((text == NULL) || (out == NULL)) {
        return false;
    }
    for (size_t i = 0; i <= (size_t)V380_LOG_ERROR; i++) {
        if (strcmp(text, v380_log_names[i]) == 0) {
            *out = (v380_log_level)i;
            return true;
        }
    }
    return false;
}

const char *v380_log_level_name(v380_log_level level)
{
    if ((level < V380_LOG_DEBUG) || (level > V380_LOG_ERROR)) {
        return "invalid";
    }
    return v380_log_names[(size_t)level];
}

/* Bottom of the logging call graph: no V380_ASSERT, no call back into
 * v380_log(), so an assertion failure can be logged without recursing
 * (rule 1) and without depending on the current filter level. */
void v380_log_emit(v380_log_level level, const char *component,
                   const char *event, const char *fields)
{
    char ts[96]; /* sized for the format's provable maximum output */
    struct timespec now = { .tv_sec = 0, .tv_nsec = 0 };
    struct tm tm;
    if ((clock_gettime(CLOCK_REALTIME, &now) != 0) ||
        (gmtime_r(&now.tv_sec, &tm) == NULL)) {
        (void)snprintf(ts, sizeof(ts), "1970-01-01T00:00:00.000Z");
    } else {
        (void)snprintf(ts, sizeof(ts),
                       "%04d-%02d-%02dT%02d:%02d:%02d.%03ldZ",
                       tm.tm_year + 1900, tm.tm_mon + 1, tm.tm_mday,
                       tm.tm_hour, tm.tm_min, tm.tm_sec,
                       now.tv_nsec / 1000000L);
    }

    /* Single composed line keeps interleaved output intact. Writes are
     * best effort: a failing log sink has no recovery path. */
    FILE *sink = (v380_log_sink != NULL) ? v380_log_sink : stderr;
    flockfile(sink);
    (void)fprintf(sink, "ts=%s level=%s component=%s event=%s%s%s\n", ts,
                  (level >= V380_LOG_DEBUG && level <= V380_LOG_ERROR)
                      ? v380_log_names[(size_t)level]
                      : "invalid",
                  (component != NULL) ? component : "-",
                  (event != NULL) ? event : "-",
                  ((fields != NULL) && (fields[0] != '\0')) ? " " : "",
                  (fields != NULL) ? fields : "");
    funlockfile(sink);
}

void v380_log(v380_log_level level, const char *component, const char *event,
              const char *fmt, ...)
{
    if (!V380_ASSERT((level >= V380_LOG_DEBUG) && (level <= V380_LOG_ERROR))) {
        return;
    }
    if (level < v380_log_cur_level) {
        return;
    }

    char fields[V380_LOG_FIELDS_MAX];
    if (fmt != NULL) {
        va_list ap;
        va_start(ap, fmt);
        (void)vsnprintf(fields, sizeof(fields), fmt, ap);
        va_end(ap);
    } else {
        fields[0] = '\0';
    }
    v380_log_emit(level, component, event, fields);
}
