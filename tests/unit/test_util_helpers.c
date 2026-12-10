/* SPDX-License-Identifier: GPL-2.0-only */

/* Low-level helper unit tests (PLAN.md section 17, "overflow checks"):
 * checked size addition and RFC 4648 base64. */

#include "test_util.h"
#include "v380/util.h"

#include <string.h>

static int size_add_ok(void)
{
    size_t out = 0;
    CHECK(v380_util_size_add(3u, 4u, &out));
    CHECK(out == 7u);
    CHECK(v380_util_size_add(0u, 0u, &out));
    CHECK(out == 0u);
    CHECK(v380_util_size_add(SIZE_MAX, 0u, &out));
    CHECK(out == SIZE_MAX);
    return 0;
}

/* An overflowing sum is reported; the destination is then unspecified
 * and must not be read (documented in include/v380/util.h). */
static int size_add_overflow(void)
{
    size_t out = 42u;
    CHECK(!v380_util_size_add(SIZE_MAX, 1u, &out));
    CHECK(!v380_util_size_add((SIZE_MAX / 2u) + 2u, SIZE_MAX / 2u, &out));
    CHECK(!v380_util_size_add(1u, SIZE_MAX, &out));
    CHECK(!v380_util_size_add(1u, 2u, NULL));
    return 0;
}

static int base64_vectors(void)
{
    /* RFC 4648 section 10 test vectors. */
    static const struct {
        const char *in;
        const char *out;
    } v[] = {
        {"", ""},
        {"f", "Zg=="},
        {"fo", "Zm8="},
        {"foo", "Zm9v"},
        {"foob", "Zm9vYg=="},
        {"fooba", "Zm9vYmE="},
        {"foobar", "Zm9vYmFy"},
    };
    char out[32];
    size_t n = 0;
    for (size_t i = 0; i < (sizeof(v) / sizeof(v[0])); i++) {
        CHECK(v380_util_base64((const uint8_t *)v[i].in, strlen(v[i].in), out,
                               sizeof(out), &n));
        CHECK(n == strlen(v[i].out));
        CHECK(memcmp(out, v[i].out, n) == 0);
    }
    return 0;
}

static int base64_limits(void)
{
    static const uint8_t in[4] = {0xff, 0xfe, 0xfd, 0xfc};
    char out[8];
    size_t n = 99u;
    /* Four bytes need eight characters; one byte less is refused. */
    CHECK(!v380_util_base64(in, sizeof(in), out, 7u, &n));
    CHECK(v380_util_base64(in, sizeof(in), out, 8u, &n));
    CHECK((n == 8u) && (memcmp(out, "//79/A==", 8u) == 0));
    CHECK(v380_util_base64(NULL, 0u, out, sizeof(out), &n));
    CHECK(n == 0u);
    CHECK(!v380_util_base64(in, V380_UTIL_BASE64_SRC_MAX + 1u, out, sizeof(out),
                            &n));
    CHECK(!v380_util_base64(in, sizeof(in), out, sizeof(out), NULL));
    return 0;
}

int main(void)
{
    RUN(size_add_ok);
    RUN(size_add_overflow);
    RUN(base64_vectors);
    RUN(base64_limits);
    return test_report();
}
