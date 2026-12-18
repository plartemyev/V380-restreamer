/* SPDX-License-Identifier: GPL-2.0-only */

/* Internal interfaces of the camera modules (camera.c, camera_login.c,
 * camera_media.c, camera_ptz.c). */

#ifndef V380_CAMERA_INTERNAL_H
#define V380_CAMERA_INTERNAL_H

#include "v380/camera.h"

#include "v380/assert.h"
#include "v380/crypto.h"
#include "v380/log.h"
#include "v380/media_login.h"
#include "v380/prelogin.h"

#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

#define V380_CAM_COMPONENT "camera"
/* Jitter window for every backoff delay: 80%..120% of the base value. */
#define V380_CAM_JITTER_LO 80u
#define V380_CAM_JITTER_SPAN 41u /* values in 0..40 -> 80..120 percent */
#define V380_CAM_MAX_READS_PER_WAKE 8
#define V380_CAM_CTRL_SINK_SIZE                                                \
    256 /* bytes drained per control-channel wake                              \
         */
#define V380_CAM_REASON_MAX 32

bool audio_cmd_in_flight(const v380_camera_stream *st);
bool audio_cmd_ready(const v380_camera_stream *st);
uint32_t backoff_timer_ms(const v380_camera_stream *st, uint64_t now,
                          uint32_t delay_ms);
void cancel_ptz_timer(v380_camera *cam, v380_loop *loop);
void close_socket(v380_camera *cam, v380_camera_stream *st, v380_loop *loop);
void connect_next(v380_camera *cam, v380_camera_stream *st, v380_loop *loop,
                  v380_cam_state next);
void detach_ptz_stream(v380_camera *cam, const v380_camera_stream *st,
                       v380_loop *loop);
void drain_fixed(v380_camera *cam, v380_camera_stream *st, v380_loop *loop);
void drain_media(v380_camera *cam, v380_camera_stream *st, v380_loop *loop);
void enter_backoff(v380_camera *cam, v380_camera_stream *st, v380_loop *loop,
                   const char *reason);
void enter_idle(v380_camera *cam, v380_camera_stream *st, v380_loop *loop,
                const char *reason);
void flush_audio_cmd(v380_camera *cam, v380_camera_stream *st, v380_loop *loop);
void flush_ptz(v380_camera *cam, v380_loop *loop);
void io_failed(v380_camera *cam, v380_camera_stream *st, v380_loop *loop,
               v380_net_err rc);
uint32_t jitter_delay(v380_camera *cam, uint32_t base_ms);
bool linger_expired(const v380_camera_stream *st, uint64_t now);
bool media_encrypted(const v380_camera_stream *st);
uint64_t monotonic_ms(void);
void on_connected(v380_camera *cam, v380_camera_stream *st, v380_loop *loop);
void on_readable(v380_camera *cam, v380_camera_stream *st, v380_loop *loop);
void on_streaming_writable(v380_camera *cam, v380_camera_stream *st, size_t qi,
                           v380_loop *loop);
void on_writable(v380_camera *cam, v380_camera_stream *st, v380_loop *loop);
bool ptz_frame_in_flight(const v380_camera *cam, const v380_camera_stream *st);
const char *quality_name(const v380_camera_stream *st);
void rearm_timer(v380_camera *cam, v380_camera_stream *st, v380_loop *loop,
                 uint32_t timeout_ms);
uint32_t stream_timeout_ms(const v380_camera_stream *st, uint64_t now);
const char *timeout_reason(v380_cam_state state);
void wipe_session_secrets(v380_camera_stream *st);

#endif /* V380_CAMERA_INTERNAL_H */
