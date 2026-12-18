/* SPDX-License-Identifier: GPL-2.0-only */

#include "test_util.h"
#include "v380/assert.h"
#include "v380/log.h"

#include <stdio.h>
#include <string.h>
#include <stdlib.h>
#include <time.h>
#include <unistd.h>

static int parse_levels(void)
{
    v380_log_level lvl = V380_LOG_ERROR;
    CHECK(v380_log_parse_level("debug", &lvl) && (lvl == V380_LOG_DEBUG));
    CHECK(v380_log_parse_level("info", &lvl) && (lvl == V380_LOG_INFO));
    CHECK(v380_log_parse_level("warn", &lvl) && (lvl == V380_LOG_WARN));
    CHECK(v380_log_parse_level("error", &lvl) && (lvl == V380_LOG_ERROR));
    CHECK(!v380_log_parse_level("Info", &lvl));
    CHECK(!v380_log_parse_level("warning", &lvl));
    CHECK(!v380_log_parse_level("", &lvl));
    CHECK(!v380_log_parse_level("debug ", &lvl));
    CHECK(!v380_log_parse_level(NULL, &lvl));
    CHECK(!v380_log_parse_level("debug", NULL));
    return 0;
}

static int level_names(void)
{
    for (int i = 0; i <= (int)V380_LOG_ERROR; i++) {
        const char *name = v380_log_level_name((v380_log_level)i);
        v380_log_level back = V380_LOG_ERROR;
        CHECK(v380_log_parse_level(name, &back));
        CHECK(back == (v380_log_level)i);
    }
    CHECK(strcmp(v380_log_level_name((v380_log_level)99), "invalid") == 0);
    CHECK(strcmp(v380_log_level_name((v380_log_level)-1), "invalid") == 0);
    return 0;
}

static int format_and_filter(void)
{
    char *buf = NULL;
    size_t buf_len = 0;
    FILE *ms = open_memstream(&buf, &buf_len);
    CHECK(ms != NULL);

    v380_log_set_sink(ms);
    v380_log_set_level(V380_LOG_DEBUG);
    v380_log(V380_LOG_DEBUG, "test", "ev1", "a=%d", 42);
    v380_log_set_level(V380_LOG_WARN);
    v380_log(V380_LOG_INFO, "test", "suppressed", NULL); /* filtered out */
    v380_log(V380_LOG_ERROR, "c2", "ev2", "b=%s", "x");
    v380_log(V380_LOG_WARN, "c3", "ev3", NULL); /* no fields */
    (void)fflush(ms);

    CHECK(buf != NULL);
    CHECK(strncmp(buf, "ts=2", 4) == 0);
    CHECK(strstr(buf, "level=debug") != NULL);
    CHECK(strstr(buf, "component=test") != NULL);
    CHECK(strstr(buf, "event=ev1") != NULL);
    CHECK(strstr(buf, "a=42") != NULL);
    CHECK(strstr(buf, "event=suppressed") == NULL);
    CHECK(strstr(buf, "event=ev2") != NULL);
    CHECK(strstr(buf, "b=x") != NULL);
    CHECK(strstr(buf, "event=ev3\n") != NULL);

    /* A field longer than the internal buffer must be truncated, never
     * overflow or split into multiple lines. */
    v380_log_set_level(V380_LOG_INFO); /* INFO passes again */
    char big[600];
    (void)memset(big, 'x', sizeof(big) - 1);
    big[sizeof(big) - 1] = '\0';
    v380_log(V380_LOG_INFO, "t", "big", "f=%s", big);
    (void)fflush(ms);
    int newlines = 0;
    for (size_t i = 0; i < buf_len; i++) {
        if (buf[i] == '\n') {
            newlines++;
        }
    }
    CHECK(newlines == 4);
    CHECK(strstr(buf, "f=xxx") != NULL);

    (void)fclose(ms);
    free(buf);
    v380_log_set_sink(NULL); /* restore stderr */
    v380_log_set_level(V380_LOG_INFO);
    return 0;
}

static int assert_facility(void)
{
    char *buf = NULL;
    size_t buf_len = 0;
    FILE *ms = open_memstream(&buf, &buf_len);
    CHECK(ms != NULL);
    v380_log_set_sink(ms);

    CHECK(!v380_assert_fail("fake.c", 7, "cond_text"));
    (void)fflush(ms);
    CHECK(strstr(buf, "event=assert_failed") != NULL);
    CHECK(strstr(buf, "file=fake.c") != NULL);
    CHECK(strstr(buf, "line=7") != NULL);
    CHECK(strstr(buf, "cond=cond_text") != NULL);

    (void)fclose(ms);
    free(buf);
    v380_log_set_sink(NULL);
    return 0;
}

static int rate_limit(void)
{
    char *buf = NULL;
    size_t buf_len = 0;
    FILE *ms = open_memstream(&buf, &buf_len);
    CHECK(ms != NULL);
    v380_log_set_sink(ms);
    v380_log_set_level(V380_LOG_INFO);
    v380_log(V380_LOG_INFO, "rate", "burst", "id=1");
    v380_log(V380_LOG_INFO, "rate", "burst", "id=1");
    v380_log(V380_LOG_INFO, "rate", "burst", "id=1");
    v380_log(V380_LOG_INFO, "rate", "burst", "id=2"); /* distinct fields */
    struct timespec pause = { .tv_sec = 1, .tv_nsec = 50000000L };
    CHECK(nanosleep(&pause, NULL) == 0);
    v380_log(V380_LOG_INFO, "rate", "burst", "id=1");
    (void)fflush(ms);
    CHECK(buf != NULL);
    unsigned lines = 0u;
    const char *p = buf;
    while ((p = strstr(p, "event=burst")) != NULL) {
        lines++;
        p++;
    }
    CHECK(lines == 3u); /* id=1, id=2, and id=1 with the suppressed count */
    CHECK(strstr(buf, "event=burst id=1 suppressed=2\n") != NULL);
    CHECK(strstr(buf, "event=burst id=2\n") != NULL);
    (void)fclose(ms);
    free(buf);
    v380_log_set_sink(NULL);
    return 0;
}

/* A full stderr pipe drops lines and counts them instead of blocking. */
static int nonblocking_stderr_drop(void)
{
    int saved = dup(STDERR_FILENO);
    CHECK(saved >= 0);
    int pfd[2] = { -1, -1 };
    CHECK(pipe(pfd) == 0);
    CHECK(dup2(pfd[1], STDERR_FILENO) == STDERR_FILENO);
    CHECK(v380_log_init() == 0);
    v380_log_set_sink(NULL);
    v380_log_set_level(V380_LOG_INFO);
    uint8_t fill[4096];
    (void)memset(fill, 'z', sizeof(fill));
    int chunks = 0;
    for (int i = 0; i < 1024; i++) {
        ssize_t w = write(pfd[1], fill, sizeof(fill));
        if (w <= 0) {
            break;
        }
        chunks++;
    }
    CHECK(chunks > 0);
    uint64_t before = v380_log_dropped_count();
    v380_log(V380_LOG_INFO, "drop", "full_pipe", "n=1");
    CHECK(v380_log_dropped_count() == before + 1u);
    CHECK(dup2(saved, STDERR_FILENO) == STDERR_FILENO);
    CHECK(close(saved) == 0);
    CHECK(close(pfd[0]) == 0);
    CHECK(close(pfd[1]) == 0);
    return 0;
}

int main(void)
{
    RUN(parse_levels);
    RUN(level_names);
    RUN(format_and_filter);
    RUN(assert_facility);
    RUN(rate_limit);
    RUN(nonblocking_stderr_drop);
    return test_report();
}
