/* SPDX-License-Identifier: GPL-2.0-only */

/* Service instance and event routing (PLAN.md sections 5.2, 5.3): owns the
 * camera table and the RTSP server and routes every loop event through one
 * bounded switch — the single static dispatch required by rule 9
 * (section 16.1). */

#ifndef V380_SERVICE_H
#define V380_SERVICE_H

#include "v380/config.h"
#include "v380/frame.h"
#include "v380/loop.h"
#include "v380/ptz.h"

#include <stddef.h>
#include <stdint.h>

/* Periodic per-stream and server stats summary interval (PLAN.md 15). */
#define V380_SERVICE_STATS_INTERVAL_MS 30000u

/* Starts every configured camera session (or leaves them IDLE in on_demand
 * mode until RTSP clients attach) and the RTSP listener. Returns 0 on success,
 * -ENOMEM when a per-stream frame buffer, an AES context, or the RTSP queue
 * pool cannot be allocated, a negative errno when the RTSP listener cannot be
 * bound or the stats timer cannot be armed, or -EINVAL when the service was
 * already initialized or called with invalid parameters. Camera connect/auth
 * failures are handled by the per-camera state machines (bounded backoff) and
 * never fail initialization. */
[[nodiscard]] int v380_service_init(v380_loop *loop, const v380_config *cfg);

/* Closes all RTSP clients and camera sessions; safe to call once before
 * loop teardown. When stopping is true, sends systemd STOPPING=1 first; the
 * in-process SIGHUP reload passes false and immediately re-initializes. */
void v380_service_shutdown(bool stopping);

/* Frame bus (PLAN.md section 5.1): hands one decrypted, validated video
 * access unit of a camera stream to its RTSP subscribers. au is the
 * Annex-B payload without the media header, key_hint the camera's own
 * I-frame flag and capture_ms the unit's media-header timestamp, which
 * places it on the stream's RTP timeline. Called by the camera module from
 * its event dispatch; never blocks or allocates, and does nothing while the
 * service is not running. */
void v380_service_publish_frame(uint32_t camera_index, v380_stream_kind quality,
                                const uint8_t *au, size_t len,
                                const v380_h264_info *info, bool key_hint,
                                uint64_t capture_ms);

/* Frame bus for audio (M5): hands one decrypted audio frame of a camera
 * stream to its RTSP subscribers. pcm holds packets 20 ms G.711 A-law
 * packets on behalf of the clients that set up the audio track; capture_ms
 * is the frame's media-header timestamp. Same contract as
 * v380_service_publish_frame(). */
void v380_service_publish_audio(uint32_t camera_index, v380_stream_kind quality,
                                const uint8_t *pcm, size_t packets,
                                uint64_t capture_ms);

/* A camera stream went down (the media session ended). The RTSP sessions
 * bound to it stay open, but their video keyframe gate is re-armed and
 * queued media from the ended session is dropped; the next keyframe of the
 * reconnected stream resumes the clients (PLAN.md section 6.2). No-op while
 * the service is not running. */
void v380_service_stream_down(uint32_t camera_index,
                              v380_stream_kind quality);

/* Updates the active RTSP demand count for a camera stream (clients waiting
 * on DESCRIBE or bound to it via SETUP). In on_demand mode, demand > 0 wakes
 * an IDLE stream and demand == 0 starts the idle linger grace period before
 * disconnecting from the camera. No-op while the service is not running. */
void v380_service_stream_demand(uint32_t camera_index,
                                v380_stream_kind quality, uint32_t demand);

/* Notes transient interest in a camera stream (an immediately answered
 * DESCRIBE whose client is expected to follow with SETUP). In on_demand mode,
 * wakes an IDLE stream or refreshes its linger deadline. No-op while the
 * service is not running. */
void v380_service_stream_touch(uint32_t camera_index,
                               v380_stream_kind quality);

/* Enqueues a PTZ move command onto an active STREAMING session of the named
 * camera. Returns V380_PTZ_E_NO_STREAM while the service is not running or
 * when the camera has no active stream. */
[[nodiscard]] v380_ptz_err v380_service_ptz_move(uint32_t camera_index,
                                                 v380_ptz_cmd cmd,
                                                 uint32_t stop_ms);

/* Enqueues an explicit PTZ stop onto the named camera. */
[[nodiscard]] v380_ptz_err v380_service_ptz_stop(uint32_t camera_index);

#endif /* V380_SERVICE_H */
