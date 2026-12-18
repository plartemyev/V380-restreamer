/* SPDX-License-Identifier: GPL-2.0-only */

/* Unit tests for PTZ framing, velocity mapping, bounded queue, and 5 cmd/s
 * sliding-window rate limiter (docs/PROTOCOL.md section 9, PLAN.md 12.3). */

#include "test_util.h"
#include "v380/ptz.h"

#include <string.h>

static int wire_frames_exact(void)
{
    static const uint8_t exp_right[16] = {
        0xaa, 0x00, 0x00, 0x00, 0xe8, 0x03, 0xe8, 0x03,
        0xea, 0x03, 0xe8, 0x03, 0x00, 0x00, 0x00, 0x00};
    static const uint8_t exp_left[16] = {
        0xaa, 0x00, 0x00, 0x00, 0xe8, 0x03, 0xe8, 0x03,
        0xe9, 0x03, 0xe8, 0x03, 0x00, 0x00, 0x00, 0x00};
    static const uint8_t exp_up[16] = {
        0xaa, 0x00, 0x00, 0x00, 0xe8, 0x03, 0xe8, 0x03,
        0xe8, 0x03, 0xeb, 0x03, 0x00, 0x00, 0x00, 0x00};
    static const uint8_t exp_down[16] = {
        0xaa, 0x00, 0x00, 0x00, 0xe8, 0x03, 0xe8, 0x03,
        0xe8, 0x03, 0xec, 0x03, 0x00, 0x00, 0x00, 0x00};
    static const uint8_t exp_stop[16] = {
        0xaa, 0x00, 0x00, 0x00, 0xe8, 0x03, 0xe8, 0x03,
        0xe8, 0x03, 0xe8, 0x03, 0x00, 0x00, 0x00, 0x00};
    uint8_t buf[V380_PTZ_FRAME_SIZE];
    CHECK(v380_ptz_build_frame(V380_PTZ_RIGHT, buf));
    CHECK(memcmp(buf, exp_right, 16u) == 0);
    CHECK(v380_ptz_build_frame(V380_PTZ_LEFT, buf));
    CHECK(memcmp(buf, exp_left, 16u) == 0);
    CHECK(v380_ptz_build_frame(V380_PTZ_UP, buf));
    CHECK(memcmp(buf, exp_up, 16u) == 0);
    CHECK(v380_ptz_build_frame(V380_PTZ_DOWN, buf));
    CHECK(memcmp(buf, exp_down, 16u) == 0);
    CHECK(v380_ptz_build_frame(V380_PTZ_STOP, buf));
    CHECK(memcmp(buf, exp_stop, 16u) == 0);
    CHECK(strcmp(v380_ptz_cmd_name(V380_PTZ_RIGHT), "right") == 0);
    CHECK(strcmp(v380_ptz_cmd_name(V380_PTZ_STOP), "stop") == 0);
    return 0;
}

static int velocity_mapping(void)
{
    CHECK(v380_ptz_from_velocity(0.0, 0.0) == V380_PTZ_STOP);
    CHECK(v380_ptz_from_velocity(1e-7, -1e-7) == V380_PTZ_STOP);
    CHECK(v380_ptz_from_velocity(0.5, 0.0) == V380_PTZ_RIGHT);
    CHECK(v380_ptz_from_velocity(-0.5, 0.2) == V380_PTZ_LEFT);
    CHECK(v380_ptz_from_velocity(0.1, 0.8) == V380_PTZ_UP);
    CHECK(v380_ptz_from_velocity(-0.1, -0.8) == V380_PTZ_DOWN);
    CHECK(v380_ptz_from_velocity(0.5, 0.5) == V380_PTZ_RIGHT);
    return 0;
}

static int stop_bypasses_rate_limit(void)
{
    v380_ptz_queue q;
    v380_ptz_queue_init(&q);
    for (uint64_t i = 0u; i < V380_PTZ_RATE_LIMIT; i++) {
        CHECK(v380_ptz_queue_push(&q, V380_PTZ_RIGHT, 1000u + (i * 100u)) ==
              V380_PTZ_OK);
    }
    /* The window is full: a move is limited, but STOP is always accepted,
     * clears the queued moves, and leaves the rate history untouched. */
    CHECK(v380_ptz_queue_push(&q, V380_PTZ_LEFT, 1450u) ==
          V380_PTZ_E_RATE_LIMIT);
    CHECK(q.dropped_total == 1u);
    CHECK(v380_ptz_queue_push(&q, V380_PTZ_STOP, 1500u) == V380_PTZ_OK);
    CHECK(!q.moving);
    CHECK(q.count == 1u);
    CHECK(q.rate_count == V380_PTZ_RATE_LIMIT);
    CHECK(q.dropped_total == 1u);
    /* STOP did not free a rate slot: another move is still limited. */
    CHECK(v380_ptz_queue_push(&q, V380_PTZ_RIGHT, 1510u) ==
          V380_PTZ_E_RATE_LIMIT);
    CHECK(q.dropped_total == 2u);
    return 0;
}

static int rate_limit_and_queue(void)
{
    v380_ptz_queue q;
    v380_ptz_queue_init(&q);
    /* Five commands within 1 s succeed; the sixth is rate-limited. */
    for (uint64_t i = 0u; i < V380_PTZ_RATE_LIMIT; i++) {
        CHECK(v380_ptz_queue_push(&q, V380_PTZ_RIGHT, 1000u + (i * 100u)) ==
              V380_PTZ_OK);
    }
    CHECK(q.moving);
    CHECK(v380_ptz_queue_push(&q, V380_PTZ_LEFT, 1500u) ==
          V380_PTZ_E_RATE_LIMIT);
    CHECK(q.dropped_total == 1u);
    /* Once the oldest timestamp leaves the 1000 ms window, pushing works again. */
    CHECK(v380_ptz_queue_push(&q, V380_PTZ_UP, 2000u) == V380_PTZ_OK);
    CHECK(v380_ptz_queue_push(&q, V380_PTZ_DOWN, 2100u) == V380_PTZ_OK);
    CHECK(v380_ptz_queue_push(&q, V380_PTZ_LEFT, 2200u) == V380_PTZ_OK);
    CHECK(q.count == V380_PTZ_QUEUE_DEPTH);
    /* Queue depth 8 cap rejects the 9th queued move even when rate allows it. */
    CHECK(v380_ptz_queue_push(&q, V380_PTZ_RIGHT, 5000u) ==
          V380_PTZ_E_QUEUE_FULL);
    CHECK(q.dropped_total == 2u);
    /* Explicit STOP clears queued moves and takes effect immediately. */
    CHECK(v380_ptz_queue_push(&q, V380_PTZ_STOP, 5100u) == V380_PTZ_OK);
    CHECK(!q.moving);
    CHECK(q.count == 1u);
    /* Auto-stop bypasses rate limit even right after a burst. */
    for (uint64_t i = 0u; i < V380_PTZ_RATE_LIMIT; i++) {
        CHECK(v380_ptz_queue_push(&q, V380_PTZ_RIGHT, 9000u + i) ==
              V380_PTZ_OK);
    }
    CHECK(v380_ptz_queue_push(&q, V380_PTZ_LEFT, 9050u) ==
          V380_PTZ_E_RATE_LIMIT);
    v380_ptz_queue_push_autostop(&q);
    CHECK(!q.moving);
    CHECK(q.count == 1u);
    CHECK(v380_ptz_queue_prepare_tx(&q));
    CHECK(q.tx_buf[8] == 0xe8u); /* STOP neutral pan */
    CHECK(q.tx_buf[10] == 0xe8u); /* STOP neutral tilt */
    /* Partial write advance keeps frame until all 16 bytes finish. */
    v380_ptz_queue_advance_tx(&q, 7u);
    CHECK(v380_ptz_queue_has_pending(&q));
    CHECK(v380_ptz_queue_prepare_tx(&q));
    CHECK(q.tx_off == 7u);
    v380_ptz_queue_advance_tx(&q, 9u);
    CHECK(!v380_ptz_queue_has_pending(&q));
    return 0;
}

int main(void)
{
    RUN(wire_frames_exact);
    RUN(velocity_mapping);
    RUN(stop_bypasses_rate_limit);
    RUN(rate_limit_and_queue);
    return test_report();
}
