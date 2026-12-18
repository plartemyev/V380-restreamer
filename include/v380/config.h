/* SPDX-License-Identifier: GPL-2.0-only */

/* Strict INI-subset configuration (PLAN.md section 13.1). The parser keeps
 * everything in fixed-size buffers and performs no dynamic allocation. */

#ifndef V380_CONFIG_H
#define V380_CONFIG_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "v380/log.h"
#include "v380/net.h"

#define V380_CONFIG_MAX_CAMERAS 16
#define V380_CONFIG_NAME_MAX 64
#define V380_CONFIG_USERNAME_MAX 32
/* The cmd 1167 password envelope carries a 48-byte padded plaintext block
 * (docs/PROTOCOL.md section 3.1); longer passwords cannot be transmitted. */
#define V380_CONFIG_PASSWORD_MAX 48
#define V380_CONFIG_PATH_MAX 1024
#define V380_CONFIG_ERROR_MAX 512
/* Default LAN command port (docs/PROTOCOL.md section 1: "port 8800 (default;
 * configurable per camera)"). */
#define V380_CONFIG_CAMERA_PORT_DEFAULT 8800

typedef enum {
    V380_STREAM_SD = 0,
    V380_STREAM_HD = 1,
    V380_STREAM_COUNT = 2
} v380_stream_kind;

typedef enum {
    V380_CONFIG_OK = 0,
    V380_CONFIG_E_OPEN,
    V380_CONFIG_E_READ,
    V380_CONFIG_E_SYNTAX,
    V380_CONFIG_E_UNKNOWN_SECTION,
    V380_CONFIG_E_UNKNOWN_KEY,
    V380_CONFIG_E_DUPLICATE,
    V380_CONFIG_E_VALUE,
    V380_CONFIG_E_MISSING,
    V380_CONFIG_E_LIMIT,
    V380_CONFIG_E_PASSWORD
} v380_config_err;

const char *v380_config_errstr(v380_config_err err);
const char *v380_stream_name(v380_stream_kind kind);

typedef struct {
    char name[V380_CONFIG_NAME_MAX + 1];
    char username[V380_CONFIG_USERNAME_MAX + 1]; /* defaults to id as decimal */
    char ip[16];                                 /* INET_ADDRSTRLEN */
    uint32_t ip_net;                             /* network byte order */
    uint16_t port;                               /* LAN command port */
    uint32_t id;
    char password_file[V380_CONFIG_PATH_MAX];
    char password[V380_CONFIG_PASSWORD_MAX + 1]; /* secret; zeroize after use */
    size_t password_len;
    bool has_stream[V380_STREAM_COUNT];
    /* audio = on (default): the PCMA track is published (M5). The camera
     * streams audio regardless, so off drops type-0x1a frames locally. */
    bool audio;
    /* ptz_step = on: every ONVIF ContinuousMove is cut to one short step
     * (V380_PTZ_STEP_MS) whatever hold was asked for, so each press moves a
     * small fixed distance and stops. Off (default) keeps the app's
     * press-and-hold (docs/PROTOCOL.md section 9). */
    bool ptz_step;
} v380_camera_config;

#define V380_CONFIG_DEFAULT_BIND "127.0.0.1"

typedef struct {
    /* RTSP and default HTTP listen addresses: IPv4 or IPv6 literals, with
     * "::" serving both address families on a dual-stack listener. */
    char bind[V380_IP_STR_MAX];
    v380_ip_addr bind_addr;
    char http_bind[V380_IP_STR_MAX]; /* HTTP/ONVIF; defaults to bind */
    v380_ip_addr http_bind_addr;
    uint16_t rtsp_port;
    uint16_t http_port;
    v380_log_level log_level;
    /* stream_mode: on_demand (false, default) connects a camera stream only
     * while RTSP clients want it; always (true) connects every configured
     * stream at startup and keeps it running. */
    bool always_on; /* on_demand (false) | always (true) */
    /* Optional HTTP/ONVIF and RTSP Digest authentication. Enabled when
     * auth_password_file is set; auth_user defaults to "v380". */
    char auth_user[V380_CONFIG_USERNAME_MAX + 1];
    char auth_password_file[V380_CONFIG_PATH_MAX];
    char auth_password[V380_CONFIG_PASSWORD_MAX + 1]; /* secret; zeroize */
    size_t auth_password_len;
} v380_server_config;

typedef struct {
    v380_server_config server;
    v380_camera_config cameras[V380_CONFIG_MAX_CAMERAS];
    size_t camera_count;
} v380_config;

/* Parses and validates the file, then reads every password file. On any
 * error *cfg is zeroized (secrets included) before returning. err receives a
 * "<path>:<line>: message" string when err/errlen are provided. */
[[nodiscard]] v380_config_err v380_config_load(const char *path,
                                               v380_config *cfg, char *err,
                                               size_t errlen);

/* Parses and validates a configuration directly from a memory buffer without
 * touching the filesystem: password_file/auth_password_file syntax and bounds
 * are validated and pw_buf[0..pw_len) is decoded through the same rules. Used
 * by unit tests and fuzz_config so fuzzing never opens arbitrary paths. */
[[nodiscard]] v380_config_err v380_config_parse_mem(
    const char *buf, size_t len, const char *pw_buf, size_t pw_len,
    v380_config *cfg, char *err, size_t errlen);

/* Zeroizes the whole structure, including password material. */
void v380_config_zero(v380_config *cfg);

#endif /* V380_CONFIG_H */
