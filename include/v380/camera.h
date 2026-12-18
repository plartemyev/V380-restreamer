/* SPDX-License-Identifier: GPL-2.0-only */

/* Per-camera login session. Each
 * configured quality (SD/HD) is an independent camera_stream state machine:
 *
 * IDLE -> CONNECTING -> AUTH_TX -> AUTH_RX -> PRELOGIN_CONNECTING
 *    -> PRELOGIN_TX -> PRELOGIN_RX -> MEDIA_CONNECTING -> MEDIA_TX
 *    -> MEDIA_RX -> STREAM_TX -> STREAMING
 *
 * with every failure entering BACKOFF (exponential for network-class
 * failures, minute-scale for auth rejections). AUTH+PRELOGIN+MEDIA each run
 * on their own TCP connection (docs/PROTOCOL.md sections 1, 4, 5); after
 * PRELOGIN_RX the prelogin connection stays open as the stream's control
 * channel and carries the periodic heartbeat. The state machine is driven by
 * the service dispatcher; each stream owns a media socket and, once adopted,
 * a control socket, each with one watcher and at most one outstanding timer
 * of each kind, keyed by the stream slot id = camera index * 2 + quality.
 *
 * STREAMING assembles the media frames (src/frame.c): video is decrypted
 * with the 64/80-byte stride and validated as H.264, audio (M5) with a
 * contiguous AES run and repacketized as PCMA (src/audio.c). Each stream
 * owns one fixed assembly buffer and one reusable AES-128-ECB context, both
 * created by v380_camera_init and released by v380_camera_shutdown.
 * Every other frame type is consumed and discarded; it never blocks
 * video. */

#ifndef V380_CAMERA_H
#define V380_CAMERA_H

#include "v380/audio.h"
#include "v380/auth.h"
#include "v380/config.h"
#include "v380/crypto.h"
#include "v380/frame.h"
#include "v380/loop.h"
#include "v380/media_login.h"
#include "v380/net.h"
#include "v380/prelogin.h"
#include "v380/ptz.h"

#include <stddef.h>
#include <stdint.h>

/* Timeouts and backoff policy (docs/PROTOCOL.md section 11,
 * sections 6.1 and 8): exponential network backoff 1 s..30 s with +/-20%
 * jitter; authentication rejections back off for a minute-scale interval
 * with the same jitter; every login stage gets the 5 s response timeout;
 * a streaming connection that stays silent for 10 s is recycled. All
 * constants are unsigned so shifting stays unsigned. */
#define V380_CAM_CONNECT_TIMEOUT_MS 5000u
#define V380_CAM_AUTH_TIMEOUT_MS 5000u
#define V380_CAM_PRELOGIN_TIMEOUT_MS 5000u
#define V380_CAM_MEDIA_TIMEOUT_MS 5000u
#define V380_CAM_STREAM_IDLE_MS 10000u
#define V380_CAM_BACKOFF_BASE_MS 1000u
#define V380_CAM_BACKOFF_MAX_MS 30000u
#define V380_CAM_AUTH_REJECT_BACKOFF_MS 60000u
/* Grace period before stopping an on_demand stream after its last subscriber
 * or DESCRIBE leaves; covers the DESCRIBE->SETUP gap and rapid reconnects. */
#define V380_CAM_ONDEMAND_LINGER_MS 5000u
/* Control-channel heartbeat on the kept-open 377/477 connection
 * (docs/PROTOCOL.md section 4): the app's first beat follows the 477
 * response by 2.4-2.8 s, then repeats every ~3.0 s. */
#define V380_CAM_CTRL_FIRST_MS 2500u
#define V380_CAM_CTRL_PERIOD_MS 3000u
/* The app's sound/audio-enable command follows cmd 303 by 0.2-0.4 s
 * (docs/PROTOCOL.md section 6). */
#define V380_CAM_AUDIO_CMD_DELAY_MS 300u
/* Streaming read buffer (: camera read buffer 64 KiB). */
#define V380_CAM_RX_SIZE ((size_t)65536u)

typedef enum {
    V380_CAM_IDLE = 0,
    V380_CAM_CONNECTING,          /* auth TCP connect in progress */
    V380_CAM_AUTH_TX,             /* writing cmd 1167 */
    V380_CAM_AUTH_RX,             /* reading cmd 1168 */
    V380_CAM_PRELOGIN_CONNECTING, /* prelogin TCP connect (new connection) */
    V380_CAM_PRELOGIN_TX,         /* writing cmd 377 */
    V380_CAM_PRELOGIN_RX,         /* reading cmd 477 */
    V380_CAM_MEDIA_CONNECTING,    /* media TCP connect (new connection) */
    V380_CAM_MEDIA_TX,            /* writing cmd 301 */
    V380_CAM_MEDIA_RX,            /* reading [ack] || cmd 401 */
    V380_CAM_STREAM_TX,           /* writing cmd 303 */
    V380_CAM_STREAMING,           /* camera sends media; M3 parses frames */
    V380_CAM_BACKOFF              /* waiting for the retry timer */
} v380_cam_state;

/* Cumulative per-stream counters. Preserved
 * across reconnects and on_demand idle cycles for periodic stats logging and
 * Prometheus metrics. */
typedef struct {
    uint64_t connects;          /* session start attempts (CONNECTING) */
    uint64_t stream_ups;        /* sessions that reached STREAMING */
    uint64_t reconnects;        /* entries into BACKOFF (network or auth) */
    uint64_t auth_fail_user;    /* cmd 1168 result 1011 */
    uint64_t auth_fail_pass;    /* cmd 1168 result 1012 */
    uint64_t auth_fail_device;  /* cmd 1168 result 1018 */
    uint64_t auth_fail_other;   /* other non-1001 or malformed cmd 1168 */
    uint64_t video_frames;      /* decrypted and validated video frames */
    uint64_t video_dropped;     /* video frames dropped (short/decrypt/h264) */
    uint64_t audio_frames;      /* decrypted audio frames (type 0x1a) */
    uint64_t audio_dropped;     /* audio frames lost to length or decrypt */
    uint64_t audio_unsupported; /* legacy type-0x16 audio frames dropped */
    uint64_t codec_unsupported; /* non-H.264 / H.265 video frames dropped */
    uint64_t other_frames;      /* control / locally discarded frames */
} v380_stream_stats;

typedef struct {
    v380_cam_state state;
    bool configured; /* the config lists this quality */
    bool on_demand;  /* false = always connected; true = connect on demand */
    uint8_t quality; /* v380_stream_kind value: 0 = SD, 1 = HD */
    int fd;
    int watch_slot;
    int timer;
    /* Control channel (docs/PROTOCOL.md section 4): the 377/477 connection
     * kept open for the live session once PRELOGIN_RX succeeds. It carries
     * only the heartbeat; a periodic timer refills ctrl_tx, which is
     * non-empty only while a beat is partly written. */
    int ctrl_fd;
    int ctrl_watch_slot;
    int ctrl_timer;
    uint8_t ctrl_tx[V380_PRELOGIN_CTRL_FRAME_SIZE];
    size_t ctrl_tx_left;
    /* Sound/audio-enable command queued when a session reaches STREAMING and
     * written to the media connection once audio_cmd_timer expires.
     * audio_cmd_left is non-zero only until the frame is fully written. */
    int audio_cmd_timer;
    uint8_t audio_cmd[V380_MEDIA_CMD_SIZE];
    size_t audio_cmd_left;
    uint32_t failures; /* consecutive network-class failures */
    uint32_t demand;   /* active RTSP clients waiting for SDP or bound */
    /* Monotonic deadlines for on_demand idle stop and active backoff; 0 when
     * inactive. */
    uint64_t linger_deadline_ms;
    uint64_t backoff_until_ms;
    /* Auth results; opaque, never logged (docs/PROTOCOL.md section 3.2). */
    uint32_t ticket;
    /* cmd 1168 session. Intentionally unused in v1: reserved for later
     * stages (PTZ/ONVIF uplink work) so the stored auth result stays
     * complete. Not a defect while it is only copied and zeroized. */
    uint32_t session;
    /* cmd 1168 device version byte (offset 12): values > 30 use media
     * encryption; <= 30 are legacy plaintext (docs/PROTOCOL.md section 7.3). */
    uint8_t device_version;
    /* cmd 1168 audio capability byte; logged with auth_ok. The cmd 301
     * audio selector is fixed (docs/PROTOCOL.md section 5). */
    bool audio_cap;
    /* Audio track (M5). audio_enabled is set when a media login succeeds
     * with audio = on, and stays set across reconnects so a client that
     * describes the stream during a camera hiccup still gets the track;
     * it is withdrawn for a camera that sends the undecodable 0x16 variant
     * (audio_unsupported stays set for the life of the process). */
    bool audio_enabled;     /* type-0x1a frames are published; SDP offers audio */
    bool audio_unsupported; /* the legacy audio variant was seen */
    bool audio_error_logged; /* first audio drop of this streaming session */
    bool legacy_audio_logged; /* the 0x16 variant was logged this session */
    bool other_video_logged;  /* a non-H.264 video type was logged this session */
    /* Secrets: random key + encrypted password material. Zeroized after
     * use and never logged. */
    uint8_t envelope[V380_AUTH_ENVELOPE_LEN];
    /* Outgoing request; cmd 1167 (520 bytes) is the largest layout. */
    uint8_t tx[V380_AUTH_REQ_SIZE];
    size_t tx_left;
    /* Incoming bytes: handshake responses and streaming reads share this
     * buffer; cmd 1168 (256 bytes) is the largest fixed response and the
     * media stream is drained in 64 KiB reads. */
    uint8_t rx[V380_CAM_RX_SIZE];
    size_t rx_len;
    /* Negotiated media parameters from cmd 401. */
    uint16_t fps;
    uint32_t width;
    uint32_t height;
    uint32_t max_packet;
    uint8_t audio_freq_code;
    uint8_t audio_bits;
    uint8_t audio_channels;
    /* Streaming frame pipeline (M3). frame_buf and media_ecb are allocated
     * once for configured streams by v380_camera_init. */
    uint8_t *frame_buf;
    v380_frame_parser parser;
    v380_crypto_ecb *media_ecb;
    v380_h264_cache h264;
    bool frame_error_logged; /* first drop of this streaming session logged */
    bool h265_detected;      /* H.265 identified; video frames are dropped */
    v380_stream_stats stats; /* cumulative per-stream counters */
    /* Media header of the latest frame of each track (docs/PROTOCOL.md
     * section 7.2): the camera's frame-ID counter and its epoch-millisecond
     * clock, shared by audio and video. The timestamp is the frame's capture
     * instant: the frame bus carries it to the stream's RTP timeline, which
     * maps it on the service clock (RTP/RTCP). */
    uint64_t video_ts_ms;
    uint64_t audio_ts_ms;
    uint32_t video_frame_id;
    uint32_t audio_frame_id;
} v380_camera_stream;

/* Output sink of one camera stream, supplied by the owner (the service)
 * or by a test/fuzz harness. Camera code calls these callbacks instead of
 * the service global, so the dependency points one way (reviewed
 * callback-table exception, tests/rules/exceptions.toml). */
typedef struct {
    void (*publish_frame)(uint32_t camera_index, v380_stream_kind quality,
                          const uint8_t *au, size_t len,
                          const v380_h264_info *info, bool key_hint,
                          uint64_t capture_ms);
    void (*publish_audio)(uint32_t camera_index, v380_stream_kind quality,
                          const uint8_t *pcm, size_t packets,
                          uint64_t capture_ms);
    void (*stream_down)(uint32_t camera_index, v380_stream_kind quality);
} v380_camera_sink;

/* Narrow read-only views handed to the RTSP, HTTP and ONVIF modules. */
typedef struct {
    const char *name; /* configured camera name, "" when unavailable */
    bool caps_known;
    bool ptz_cap;
    bool ptz_moving;
    uint64_t ptz_commands_total;
    uint64_t ptz_dropped_total;
} v380_camera_info;

typedef struct {
    bool configured;
    bool streaming;     /* state == V380_CAM_STREAMING */
    bool audio_enabled; /* type-0x1a frames are published */
    bool audio_offered; /* SDP/ONVIF audio predicate for the stream */
    bool h264_valid;
    uint16_t fps;
    uint32_t width;
    uint32_t height;
    v380_h264_cache h264;
    v380_stream_stats stats;
    uint64_t malformed;
} v380_stream_info;

typedef struct {
    const v380_camera_config *cfg;
    const v380_camera_sink *sink;
    uint32_t index; /* position in the service camera table */
    /* Capabilities decoded from cmd 1168 (docs/PROTOCOL.md section 3.2). */
    bool caps_known;
    bool ptz_cap;
    uint8_t ptz_type;
    /* Per-camera PTZ queue, 10 Hz repeat, and auto-stop timer (PLAN 12.3). */
    v380_ptz_queue ptz;
    int ptz_timer;
    int ptz_stream; /* streaming quality index carrying PTZ, or -1 */
    v380_ptz_cmd ptz_active_cmd;
    uint64_t ptz_deadline_ms;
    /* xorshift64* state for backoff jitter; seeded once in v380_camera_init
     * (jitter has no security role, so no CSPRNG is involved). */
    uint64_t jitter_state;
    v380_camera_stream streams[V380_STREAM_COUNT];
} v380_camera;

/* Human-readable name for a camera stream state (for logs and stats). */
const char *v380_camera_state_name(v380_cam_state state);

/* Read-only views of a camera and one stream; zeroed (name "") when the
 * arguments are invalid. */
const char *v380_camera_name(const v380_camera *cam);
void v380_camera_info_get(const v380_camera *cam, v380_camera_info *out);
void v380_stream_info_get(const v380_camera *cam, size_t qi,
                          v380_stream_info *out);

/* Base reconnect delay for the given consecutive failure count (1 -> 1 s,
 * 2 -> 2 s, 3 -> 4 s,... capped at 30 s) before jitter. Exposed for tests;
 * the state machine applies +/-20% jitter on top. A failure count of 0 is a
 * programming error and recovers to the cap. */
[[nodiscard]] uint32_t v380_camera_backoff_base_ms(uint32_t failures);

/* Binds the camera to its config and service index, configures always vs
 * on_demand mode, and allocates the frame pipeline for configured streams
 * (one 8 MiB assembly buffer and one AES context per stream; startup
 * allocation, startup-only allocation). Returns 0 on success or -ENOMEM when
 * the buffers cannot be allocated (nothing is left behind; the camera is ready
 * for no further calls). */
[[nodiscard]] int v380_camera_init(v380_camera *cam,
                                   const v380_camera_config *cfg,
                                   uint32_t index, bool on_demand,
                                   const v380_camera_sink *sink);

/* Starts every configured always-on stream (CONNECTING); on_demand streams
 * remain IDLE until RTSP demand arrives. Failures enter the bounded backoff
 * path internally. If a retry timer cannot be armed (loop timer table
 * exhausted) the loop is aborted with the timer error instead of leaving the
 * stream stalled forever. */
void v380_camera_start(v380_camera *cam, v380_loop *loop);

/* Updates active RTSP demand for stream quality qi. In on_demand mode,
 * demand > 0 connects an IDLE stream and cancels any pending idle linger;
 * demand == 0 starts the linger grace period before stopping the stream. */
void v380_camera_set_demand(v380_camera *cam, size_t qi, v380_loop *loop,
                            uint32_t demand);

/* Notes transient RTSP interest (an immediately answered DESCRIBE) for stream
 * quality qi. In on_demand mode with demand == 0, wakes an IDLE stream or
 * refreshes its linger deadline so it is ready when SETUP follows. */
void v380_camera_touch(v380_camera *cam, size_t qi, v380_loop *loop);

/* Handles socket readiness flags (V380_LO_*) for stream quality qi. */
void v380_camera_on_event(v380_camera *cam, size_t qi, v380_loop *loop,
                          uint32_t events);

/* Handles the expiry of the outstanding timer of stream quality qi. */
void v380_camera_on_timer(v380_camera *cam, size_t qi, v380_loop *loop);

/* Enqueues a PTZ command onto an active STREAMING session of cam, subject to
 * capability check, 5 cmd/s rate limit, and depth-8 queue cap. A move is
 * driven by repeating its direction frame every V380_PTZ_REPEAT_MS until the
 * hold time ends (stop_ms == 0 uses V380_PTZ_STOP_DEFAULT_MS). With the
 * camera's ptz_step option the hold is always V380_PTZ_STEP_MS. */
[[nodiscard]] v380_ptz_err v380_camera_ptz_move(v380_camera *cam,
                                                v380_loop *loop,
                                                v380_ptz_cmd cmd,
                                                uint32_t stop_ms);

/* Enqueues an explicit PTZ stop and cancels any pending movement timer. */
[[nodiscard]] v380_ptz_err v380_camera_ptz_stop(v380_camera *cam,
                                                v380_loop *loop);

/* Handles expiry of cam's PTZ movement timer: repeats the active direction
 * frame on the media connection while the hold time lasts, then sends
 * PTZ_STOP. */
void v380_camera_on_ptz_timer(v380_camera *cam, v380_loop *loop);

/* Handles socket readiness flags (V380_LO_*) for the control channel of
 * stream quality qi. Inbound bytes are drained and ignored; EOF or an error
 * tears the stream down into its reconnect path. */
void v380_camera_on_ctrl_event(v380_camera *cam, size_t qi, v380_loop *loop,
                               uint32_t events);

/* Handles expiry of the control-channel heartbeat timer of stream quality
 * qi: queues the next heartbeat on the control connection. */
void v380_camera_on_ctrl_timer(v380_camera *cam, size_t qi, v380_loop *loop);

/* Handles expiry of the sound/audio-enable timer of stream quality qi:
 * writes the command onto the media connection. */
void v380_camera_on_audio_cmd_timer(v380_camera *cam, size_t qi,
                                    v380_loop *loop);

/* Closes sockets, cancels timers, frees the frame buffers and AES contexts,
 * and zeroizes secret material. Safe to call after a failed init. */
void v380_camera_shutdown(v380_camera *cam, v380_loop *loop);

#endif /* V380_CAMERA_H */
