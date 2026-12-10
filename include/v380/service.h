/* SPDX-License-Identifier: GPL-2.0-only */

/* Service instance and event routing (PLAN.md sections 5.2, 5.3): owns the
 * camera table and routes every loop event through one bounded switch —
 * the single static dispatch required by rule 9 (section 16.1). */

#ifndef V380_SERVICE_H
#define V380_SERVICE_H

#include "v380/config.h"
#include "v380/loop.h"

/* Starts every configured camera auth session. Returns 0 on success,
 * -ENOMEM when a per-stream frame buffer or AES context cannot be allocated,
 * or -EINVAL when the service was already initialized or called with invalid
 * parameters. Camera connect/auth failures are handled by the per-camera
 * state machines (bounded backoff) and never fail initialization. */
[[nodiscard]] int v380_service_init(v380_loop *loop, const v380_config *cfg);

/* Closes all camera sessions; safe to call once before loop teardown. */
void v380_service_shutdown(void);

#endif /* V380_SERVICE_H */
