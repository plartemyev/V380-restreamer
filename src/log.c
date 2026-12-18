/* SPDX-License-Identifier: GPL-2.0-only */

#include "v380/assert.h"
#include "v380/log.h"

#include <errno.h>
#include <fcntl.h>
#include <stdarg.h>
#include <stdint.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

#define V380_LOG_FIELDS_MAX 512
#define V380_LOG_LINE_MAX 1024u
#define V380_LOG_RATE_SLOTS 128u
#define V380_LOG_RATE_WINDOW_MS 1000u
#define V380_LOG_HASH_MAX 4096u

static const char *const v380_log_names[] = { "debug", "info", "warn",
                                              "error" };

typedef struct {
    uint64_t key;
    uint64_t last_ms;
    uint64_t suppressed;
    bool used;
} v380_log_rate_entry;

typedef struct {
    v380_log_rate_entry entries[V380_LOG_RATE_SLOTS];
    uint64_t dropped;
} v380_log_runtime;

/* Startup/configuration state. The PLAN.md section 16.1 rule 6 exceptions
 * document the level and sink as process-wide state set once at startup (the
 * sink is the test hook); v380_log_state holds the bounded per-event rate
 * table and the drop counter of the non-blocking stderr sink. */
static v380_log_level v380_log_cur_level = V380_LOG_INFO;
static FILE *v380_log_sink = NULL;
static v380_log_runtime v380_log_state;

int v380_log_init(void)
{
    int raw = fcntl(STDERR_FILENO, F_GETFL, 0);
    if (raw < 0) {
        return -errno;
    }
    unsigned int flags = (unsigned int)raw;
    if ((flags & (unsigned int)O_NONBLOCK) != 0u) {
        return 0;
    }
    unsigned int nonblocking = flags | (unsigned int)O_NONBLOCK;
    if (fcntl(STDERR_FILENO, F_SETFL, (int)nonblocking) != 0) {
        return -errno;
    }
    return 0;
}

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

uint64_t v380_log_dropped_count(void)
{
    return v380_log_state.dropped;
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

static uint64_t log_monotonic_ms(void)
{
    struct timespec ts;
    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0) {
        return 0;
    }
    return ((uint64_t)ts.tv_sec * 1000u) + ((uint64_t)ts.tv_nsec / 1000000u);
}

/* FNV-1a over one key part; the bound keeps the hash loop statically bounded
 * (rule 2). The formatted fields are already capped at V380_LOG_FIELDS_MAX. */
static uint64_t log_hash_part(uint64_t hash, const char *text, unsigned char sep)
{
    hash ^= (uint64_t)sep;
    hash *= UINT64_C(1099511628211);
    const char *p = (text != NULL) ? text : "-";
    for (size_t i = 0u; (i < V380_LOG_HASH_MAX) && (*p != '\0'); i++, p++) {
        hash ^= (uint64_t)(unsigned char)*p;
        hash *= UINT64_C(1099511628211);
    }
    return hash;
}

/* One line per component/event/fields key per second; returns false when the
 * line is suppressed and true with the count of previously suppressed lines
 * in *suppressed when it may be emitted. No assertions here: the assertion
 * facility logs through this path (rule 1). */
static bool log_rate_allow(const char *component, const char *event,
                           const char *fields, uint64_t *suppressed)
{
    uint64_t local = 0u;
    if (suppressed == NULL) {
        suppressed = &local;
    }
    uint64_t now = log_monotonic_ms();
    uint64_t hash = UINT64_C(14695981039346656037);
    hash = log_hash_part(hash, component, 0x1fu);
    hash = log_hash_part(hash, event, 0x1eu);
    hash = log_hash_part(hash, fields, 0x1du);
    size_t chosen = V380_LOG_RATE_SLOTS;
    size_t oldest = 0u;
    uint64_t oldest_ms = UINT64_MAX;
    for (size_t i = 0u; i < V380_LOG_RATE_SLOTS; i++) {
        v380_log_rate_entry *entry = &v380_log_state.entries[i];
        if (!entry->used) {
            if (chosen == V380_LOG_RATE_SLOTS) {
                chosen = i;
            }
            continue;
        }
        if (entry->key == hash) {
            if ((now >= entry->last_ms) &&
                ((now - entry->last_ms) < V380_LOG_RATE_WINDOW_MS)) {
                entry->suppressed++;
                return false;
            }
            *suppressed = entry->suppressed;
            entry->suppressed = 0u;
            entry->last_ms = now;
            return true;
        }
        if (entry->last_ms < oldest_ms) {
            oldest_ms = entry->last_ms;
            oldest = i;
        }
    }
    if (chosen == V380_LOG_RATE_SLOTS) {
        chosen = oldest;
    }
    v380_log_rate_entry *entry = &v380_log_state.entries[chosen];
    entry->used = true;
    entry->key = hash;
    entry->last_ms = now;
    entry->suppressed = 0u;
    *suppressed = 0u;
    return true;
}

/* Bottom of the logging call graph: no assertions and no callback, so an
 * assertion failure can be logged without recursing and a full non-blocking
 * stderr pipe drops the line and counts it instead of blocking the reactor. */
static void log_write_line(v380_log_level level, const char *component,
                           const char *event, const char *fields,
                           uint64_t suppressed)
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
    char extra[64];
    extra[0] = '\0';
    if (suppressed > 0u) {
        (void)snprintf(extra, sizeof(extra), " suppressed=%llu",
                       (unsigned long long)suppressed);
    }
    char line[V380_LOG_LINE_MAX];
    int len = snprintf(line, sizeof(line),
                       "ts=%s level=%s component=%s event=%s%s%s%s\n", ts,
                       (level >= V380_LOG_DEBUG && level <= V380_LOG_ERROR)
                           ? v380_log_names[(size_t)level]
                           : "invalid",
                       (component != NULL) ? component : "-",
                       (event != NULL) ? event : "-",
                       ((fields != NULL) && (fields[0] != '\0')) ? " " : "",
                       (fields != NULL) ? fields : "", extra);
    if ((len <= 0) || ((size_t)len >= sizeof(line))) {
        v380_log_state.dropped++;
        return;
    }
    FILE *sink = v380_log_sink;
    if (sink != NULL) {
        flockfile(sink);
        size_t wrote = fwrite(line, 1u, (size_t)len, sink);
        funlockfile(sink);
        if (wrote != (size_t)len) {
            v380_log_state.dropped++;
        }
        return;
    }
    ssize_t wrote = write(STDERR_FILENO, line, (size_t)len);
    if ((wrote < 0) || ((size_t)wrote != (size_t)len)) {
        v380_log_state.dropped++;
    }
}

/* Bottom of the logging call graph: no V380_ASSERT, no call back into
 * v380_log(), so an assertion failure can be logged without recursing
 * (rule 1) and without depending on the current filter level. */
void v380_log_emit(v380_log_level level, const char *component,
                   const char *event, const char *fields)
{
    uint64_t suppressed = 0u;
    if (!log_rate_allow(component, event, fields, &suppressed)) {
        return;
    }
    log_write_line(level, component, event, fields, suppressed);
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
    uint64_t suppressed = 0u;
    if (!log_rate_allow(component, event, fields, &suppressed)) {
        return;
    }
    log_write_line(level, component, event, fields, suppressed);
}
