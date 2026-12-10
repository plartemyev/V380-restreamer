/* SPDX-License-Identifier: GPL-2.0-only */

/* Camera authentication state machine (PLAN.md sections 6.1, 9; M1).
 *
 * IDLE -> CONNECTING -> AUTH_TX -> AUTH_RX -> AUTH_OK
 *            |             |           |
 *            +-------------+-----------+--> BACKOFF -> CONNECTING ...
 *
 * Network-class failures use exponential backoff (1 s..30 s, +/-20%
 * jitter); result codes 1011/1012/1018 are configuration problems and use
 * a minute-scale backoff with actionable log lines. Secrets (envelope,
 * request copy) are zeroized and never logged. */

#include "v380/camera.h"

#include "v380/assert.h"
#include "v380/crypto.h"
#include "v380/log.h"

#include <stdio.h>
#include <string.h>

#define V380_CAM_COMPONENT "camera"
/* Jitter window for every backoff delay: 80%..120% of the base value. */
#define V380_CAM_JITTER_LO 80u
#define V380_CAM_JITTER_SPAN 41u /* values in 0..40 -> 80..120 percent */
#define V380_CAM_MAX_READS_PER_WAKE 8

static const char *const v380_cam_state_names[] = {
    "idle", "connecting", "auth_tx", "auth_rx", "auth_ok", "backoff",
};

static void handle_response(v380_camera *cam, v380_loop *loop);

static const char *state_name(v380_cam_state state)
{
    if (!V380_ASSERT((state >= V380_CAM_IDLE) && (state <= V380_CAM_BACKOFF))) {
        return "invalid";
    }
    return v380_cam_state_names[(size_t)state];
}

void v380_camera_init(v380_camera *cam, const v380_camera_config *cfg,
                      uint32_t index)
{
    if (!V380_ASSERT(cam != NULL) || !V380_ASSERT(cfg != NULL) ||
        !V380_ASSERT(cfg->name[0] != '\0')) {
        return;
    }
    (void)memset(cam, 0, sizeof(*cam));
    cam->cfg = cfg;
    cam->index = index;
    cam->fd = -1;
    cam->watch_slot = -1;
    cam->timer = -1;
    cam->state = V380_CAM_IDLE;
}

/* Base exponential backoff for consecutive network failures, capped at
 * V380_CAM_BACKOFF_MAX_MS: 1 s, 2 s, 4 s, 8 s, 16 s, then 30 s. The first
 * failure (failures == 1) uses the base delay, not twice it. */
uint32_t v380_camera_backoff_base_ms(uint32_t failures)
{
    if (!V380_ASSERT(failures >= 1u)) {
        return V380_CAM_BACKOFF_MAX_MS;
    }
    uint32_t shift = failures - 1u;
    if (shift > 5u) {
        shift = 5u;
    }
    uint32_t base = V380_CAM_BACKOFF_BASE_MS << shift;
    return (base > V380_CAM_BACKOFF_MAX_MS) ? V380_CAM_BACKOFF_MAX_MS : base;
}

/* Applies +/-20% jitter to a base delay; falls back to the unjittered base
 * when the RNG fails so the backoff stays bounded either way. */
static uint32_t jitter_delay(uint32_t base_ms)
{
    uint32_t pct = 100u;
    if (v380_crypto_rand_below(V380_CAM_JITTER_SPAN, &pct) == V380_CRYPTO_OK) {
        pct += V380_CAM_JITTER_LO;
    }
    uint32_t delay = (base_ms / 100u) * pct;
    return (delay > 0) ? delay : base_ms;
}

/* Closes the socket and cancels the outstanding timer; state decisions stay
 * with the callers. */
static void close_socket(v380_camera *cam, v380_loop *loop)
{
    if (!V380_ASSERT(cam != NULL) || !V380_ASSERT(loop != NULL)) {
        return;
    }
    if (cam->timer >= 0) {
        v380_loop_timer_cancel(loop, cam->timer);
        cam->timer = -1;
    }
    if (cam->watch_slot >= 0) {
        v380_loop_unwatch(loop, cam->watch_slot);
        cam->watch_slot = -1;
    }
    if (cam->fd >= 0) {
        if (v380_net_close(cam->fd) != V380_NET_OK) {
            v380_log(V380_LOG_WARN, V380_CAM_COMPONENT, "close_failed",
                     "camera=%s", cam->cfg->name);
        }
        cam->fd = -1;
    }
    /* The response buffer can hold a ticket/session; never leave it behind. */
    (void)memset_explicit(cam->rx, 0, sizeof(cam->rx));
    cam->rx_len = 0;
}

/* Arms the backoff timer for the next attempt and logs the failure. A timer
 * table exhaustion is fatal for this camera: abort the loop with a non-zero
 * status rather than leaving the service alive with a camera that will
 * never be retried. */
static void arm_backoff(v380_camera *cam, v380_loop *loop, uint32_t delay_ms,
                        const char *event, const char *fields)
{
    if (!V380_ASSERT(cam != NULL) || !V380_ASSERT(loop != NULL) ||
        !V380_ASSERT(event != NULL)) {
        return;
    }
    int handle =
        v380_loop_timer(loop, delay_ms, V380_LK_TIMER, cam->index, 0);
    if (handle < 0) {
        cam->timer = -1;
        v380_log(V380_LOG_ERROR, V380_CAM_COMPONENT, "timer_failed",
                 "camera=%s errno=%d", cam->cfg->name, -handle);
        v380_loop_abort(loop, handle);
        return;
    }
    cam->timer = handle;
    v380_log(V380_LOG_WARN, V380_CAM_COMPONENT, event,
             "camera=%s delay_ms=%u%s", cam->cfg->name, delay_ms,
             (fields != NULL) ? fields : "");
}

/* Network-class failure: exponential backoff with jitter. */
static void enter_backoff(v380_camera *cam, v380_loop *loop, const char *reason)
{
    if (!V380_ASSERT(cam != NULL) || !V380_ASSERT(loop != NULL) ||
        !V380_ASSERT(reason != NULL)) {
        return;
    }
    cam->failures++;
    uint32_t delay = jitter_delay(v380_camera_backoff_base_ms(cam->failures));
    close_socket(cam, loop);
    cam->state = V380_CAM_BACKOFF;
    char fields[64];
    (void)snprintf(fields, sizeof(fields), " reason=%s", reason);
    arm_backoff(cam, loop, delay, "reconnect", fields);
}

/* Auth-level rejection (1011/1012/1018): configuration problem with an
 * actionable hint; minute-scale backoff with the same jitter. */
static void enter_auth_reject(v380_camera *cam, v380_loop *loop,
                              const v380_auth_response *resp)
{
    if (!V380_ASSERT(cam != NULL) || !V380_ASSERT(loop != NULL) ||
        !V380_ASSERT(resp != NULL)) {
        return;
    }
    v380_auth_class cls = v380_auth_classify(resp->result);
    const char *name = v380_auth_class_name(cls);
    const char *hint = "check camera configuration";
    if (cls == V380_AUTH_CLASS_REJECT_USER) {
        hint = "check username/id";
    } else if (cls == V380_AUTH_CLASS_REJECT_PASSWORD) {
        hint = "check password_file";
    } else if (cls == V380_AUTH_CLASS_REJECT_DEVICE) {
        hint = "check camera id";
    }
    uint32_t delay = jitter_delay(V380_CAM_AUTH_REJECT_BACKOFF_MS);
    close_socket(cam, loop);
    cam->failures = 0;
    cam->state = V380_CAM_BACKOFF;
    char fields[128];
    (void)snprintf(fields, sizeof(fields), " result=%s hint=\"%s\"", name,
                   hint);
    arm_backoff(cam, loop, delay, "auth_rejected", fields);
}

void v380_camera_start(v380_camera *cam, v380_loop *loop)
{
    if (!V380_ASSERT(cam != NULL) || !V380_ASSERT(loop != NULL) ||
        !V380_ASSERT(cam->cfg != NULL) || !V380_ASSERT(cam->fd < 0)) {
        return;
    }
    int fd = -1;
    if (v380_net_connect_start(cam->cfg->ip_net, cam->cfg->port, &fd) !=
        V380_NET_OK) {
        /* Immediate failure (e.g. connection refused): the same bounded
         * retry path as late failures, driven by the backoff timer. */
        enter_backoff(cam, loop, "connect_refused");
        return;
    }
    cam->fd = fd;
    cam->watch_slot = v380_loop_watch(loop, fd, V380_LK_CAMERA, cam->index,
                                      V380_LO_OUT);
    if (cam->watch_slot < 0) {
        (void)v380_net_close(fd);
        cam->fd = -1;
        enter_backoff(cam, loop, "watch_failed");
        return;
    }
    cam->timer = v380_loop_timer(loop, V380_CAM_CONNECT_TIMEOUT_MS,
                                 V380_LK_TIMER, cam->index, 0);
    if (cam->timer < 0) {
        enter_backoff(cam, loop, "timer_failed");
        return;
    }
    cam->state = V380_CAM_CONNECTING;
    v380_log(V380_LOG_DEBUG, V380_CAM_COMPONENT, "connecting",
             "camera=%s state=%s", cam->cfg->name, state_name(cam->state));
}

/* CONNECTING: socket became writable -> verify, build and send the request. */
static void on_connected(v380_camera *cam, v380_loop *loop)
{
    if (!V380_ASSERT(cam != NULL) || !V380_ASSERT(loop != NULL) ||
        !V380_ASSERT(cam->cfg != NULL)) {
        return;
    }
    if (v380_net_connect_finish(cam->fd) != V380_NET_OK) {
        enter_backoff(cam, loop, "connect_failed");
        return;
    }
    if (v380_crypto_rand_alnum((char *)cam->envelope, V380_AUTH_KEY_LEN) !=
        V380_CRYPTO_OK) {
        enter_backoff(cam, loop, "rng_failed");
        return;
    }
    if (v380_auth_build_envelope(cam->cfg->password, cam->cfg->password_len,
                                 cam->envelope, cam->envelope) !=
        V380_AUTH_E_OK) {
        enter_backoff(cam, loop, "envelope_failed");
        return;
    }
    if (v380_auth_build_request(cam->cfg->id, cam->cfg->username, cam->envelope,
                                cam->tx) != V380_AUTH_E_OK) {
        enter_backoff(cam, loop, "request_failed");
        return;
    }
    cam->tx_left = V380_AUTH_REQ_SIZE;
    cam->state = V380_CAM_AUTH_TX;
    /* Keep OUT interest until the whole 520-byte request is written. */
    if (v380_loop_watch_set(loop, cam->watch_slot, V380_LO_OUT) != 0) {
        enter_backoff(cam, loop, "watch_failed");
    }
}

/* AUTH_TX: write remaining request bytes, then wait for the response. */
static void on_writable(v380_camera *cam, v380_loop *loop)
{
    if (!V380_ASSERT(cam != NULL) || !V380_ASSERT(loop != NULL)) {
        return;
    }
    size_t sent = V380_AUTH_REQ_SIZE - cam->tx_left;
    size_t remaining = cam->tx_left;
    v380_net_err rc = v380_net_write(cam->fd, cam->tx + sent, &remaining);
    cam->tx_left = remaining;
    if (rc == V380_NET_WOULD_BLOCK) {
        return; /* the loop re-reports writability */
    }
    if (rc != V380_NET_OK) {
        enter_backoff(cam, loop, "send_failed");
        return;
    }
    v380_crypto_zero(cam->tx, sizeof(cam->tx)); /* sent; wipe the copy */
    cam->rx_len = 0;
    cam->state = V380_CAM_AUTH_RX;
    if (v380_loop_watch_set(loop, cam->watch_slot, V380_LO_IN) != 0) {
        enter_backoff(cam, loop, "watch_failed");
        return;
    }
    /* Replace the connect timer with the auth-response timer. */
    if (cam->timer >= 0) {
        v380_loop_timer_cancel(loop, cam->timer);
    }
    cam->timer = v380_loop_timer(loop, V380_CAM_AUTH_TIMEOUT_MS, V380_LK_TIMER,
                                 cam->index, 0);
    if (cam->timer < 0) {
        cam->timer = -1;
        enter_backoff(cam, loop, "timer_failed");
    }
}

/* AUTH_RX: bounded drain loop until the full 256-byte response arrives. */
static void on_readable(v380_camera *cam, v380_loop *loop)
{
    if (!V380_ASSERT(cam != NULL) || !V380_ASSERT(loop != NULL)) {
        return;
    }
    for (int i = 0; i < V380_CAM_MAX_READS_PER_WAKE; i++) {
        v380_net_err rc =
            v380_net_read(cam->fd, cam->rx, V380_AUTH_RESP_SIZE, &cam->rx_len);
        if (rc == V380_NET_WOULD_BLOCK) {
            return; /* drained for now */
        }
        if (rc == V380_NET_EOF) {
            enter_backoff(cam, loop, "auth_eof");
            return;
        }
        if (rc != V380_NET_OK) {
            enter_backoff(cam, loop, "auth_read_error");
            return;
        }
        if (cam->rx_len >= V380_AUTH_RESP_SIZE) {
            handle_response(cam, loop);
            return;
        }
    }
    /* Cap reached with an incomplete response: wait for the next wake. */
}

/* Handles a fully received cmd 1168 response. The parsed ticket/session are
 * copied only into the local response struct, which is wiped before return. */
static void handle_response(v380_camera *cam, v380_loop *loop)
{
    if (!V380_ASSERT(cam != NULL) || !V380_ASSERT(loop != NULL)) {
        return;
    }
    v380_auth_response resp;
    (void)memset(&resp, 0, sizeof(resp));
    bool parsed = v380_auth_parse_response(cam->rx, &resp) == V380_AUTH_E_OK;
    v380_auth_class cls = parsed ? v380_auth_classify(resp.result)
                                 : V380_AUTH_CLASS_OTHER;
    if (!parsed) {
        enter_backoff(cam, loop, "auth_bad_response");
    } else if (cls == V380_AUTH_CLASS_OTHER) {
        /* Camera-specific failure: bounded retry like network errors. */
        v380_log(V380_LOG_WARN, V380_CAM_COMPONENT, "auth_error",
                 "camera=%s result=%u", cam->cfg->name, resp.result);
        enter_backoff(cam, loop, "auth_error");
    } else if (cls != V380_AUTH_CLASS_OK) {
        enter_auth_reject(cam, loop, &resp);
    } else {
        /* close_socket() wipes the response buffer including the ticket. */
        close_socket(cam, loop);
        cam->failures = 0;
        cam->state = V380_CAM_AUTH_OK;
        v380_crypto_zero(cam->envelope, sizeof(cam->envelope));
        v380_crypto_zero(cam->tx, sizeof(cam->tx));
        v380_log(V380_LOG_INFO, V380_CAM_COMPONENT, "auth_ok",
                 "camera=%s channels=%u audio=%d ptz=%d", cam->cfg->name,
                 resp.caps.channels, resp.caps.audio ? 1 : 0,
                 resp.caps.ptz ? 1 : 0);
    }
    (void)memset_explicit(&resp, 0, sizeof(resp));
}

void v380_camera_on_timer(v380_camera *cam, v380_loop *loop)
{
    if (!V380_ASSERT(cam != NULL) || !V380_ASSERT(loop != NULL)) {
        return;
    }
    cam->timer = -1; /* the fired handle is spent */
    switch (cam->state) {
    case V380_CAM_CONNECTING:
        enter_backoff(cam, loop, "connect_timeout");
        break;
    case V380_CAM_AUTH_TX:
    case V380_CAM_AUTH_RX:
        enter_backoff(cam, loop, "auth_timeout");
        break;
    case V380_CAM_BACKOFF:
        v380_camera_start(cam, loop);
        break;
    case V380_CAM_IDLE:
    case V380_CAM_AUTH_OK:
    default:
        break; /* nothing outstanding */
    }
}

void v380_camera_on_event(v380_camera *cam, v380_loop *loop, uint32_t events)
{
    if (!V380_ASSERT(cam != NULL) || !V380_ASSERT(loop != NULL)) {
        return;
    }
    if ((events & V380_LO_ERROR) != 0) {
        if (cam->state == V380_CAM_CONNECTING) {
            /* The asynchronous connect failed (e.g. ECONNREFUSED reported
             * through SO_ERROR); classify it precisely. */
            enter_backoff(cam, loop, "connect_failed");
            return;
        }
        if ((cam->state == V380_CAM_BACKOFF) ||
            (cam->state == V380_CAM_AUTH_OK) ||
            (cam->state == V380_CAM_IDLE)) {
            return; /* socket already closed by the state transition */
        }
        enter_backoff(cam, loop, "connection_lost");
        return;
    }
    switch (cam->state) {
    case V380_CAM_CONNECTING:
        if ((events & V380_LO_OUT) != 0) {
            on_connected(cam, loop);
        }
        break;
    case V380_CAM_AUTH_TX:
        if ((events & V380_LO_OUT) != 0) {
            on_writable(cam, loop);
        } else if ((events & V380_LO_IN) != 0) {
            /* Peer closed while the request was still being written. */
            enter_backoff(cam, loop, "auth_eof");
        }
        break;
    case V380_CAM_AUTH_RX:
        if ((events & V380_LO_IN) != 0) {
            on_readable(cam, loop);
        }
        break;
    case V380_CAM_IDLE:
    case V380_CAM_AUTH_OK:
    case V380_CAM_BACKOFF:
    default:
        break; /* no socket in these states */
    }
}

void v380_camera_shutdown(v380_camera *cam, v380_loop *loop)
{
    if (!V380_ASSERT(cam != NULL) || !V380_ASSERT(loop != NULL)) {
        return;
    }
    close_socket(cam, loop);
    cam->state = V380_CAM_IDLE;
    v380_crypto_zero(cam->envelope, sizeof(cam->envelope));
    v380_crypto_zero(cam->tx, sizeof(cam->tx));
}
