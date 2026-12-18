/* SPDX-License-Identifier: GPL-2.0-only */

/* ONVIF SOAP 1.2 Device, Media, and PTZ services. Parses incoming SOAP XML with
 * the bounded tokenizer (src/http/xml.c), dispatches Device/Media/PTZ actions,
 * keeps audio configurations consistent with SDP, gates PTZ advertisement on
 * camera capability byte 67, and routes ContinuousMove/Stop to the camera PTZ
 * queue. Zero dynamic allocation. */

#ifndef V380_ONVIF_H
#define V380_ONVIF_H

#include "v380/camera.h"

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

typedef enum {
    V380_ONVIF_DEVICE = 0, /* /onvif/device_service */
    V380_ONVIF_MEDIA,      /* /onvif/media_service */
    V380_ONVIF_PTZ         /* /onvif/ptz_service */
} v380_onvif_service;

/* PTZ command sink supplied by the owner (the service) or by a test/fuzz
 * harness; ONVIF never calls the service global (reviewed callback-table
 * exception). */
typedef struct {
    v380_ptz_err (*move)(uint32_t camera_index, v380_ptz_cmd cmd,
                         uint32_t stop_ms);
    v380_ptz_err (*stop)(uint32_t camera_index);
} v380_onvif_ptz_sink;

typedef struct {
    const v380_camera *cams;
    size_t cam_count;
    const v380_onvif_ptz_sink *ptz;
    const char *host;    /* IPv4 or hostname for XAddr / RTSP URLs */
    uint16_t http_port;  /* port for ONVIF XAddr URLs */
    uint16_t rtsp_port;  /* port for GetStreamUri RTSP URLs */
    const char *version; /* firmware version string */
    v380_onvif_service service; /* service bound to the request path */
} v380_onvif_ctx;

/* Processes one SOAP 1.2 POST body, writing a SOAP 1.2 XML response (or SOAP
 * 1.2 Fault) into out[0..out_cap) and setting *out_len and *http_status
 * (200, 400, 429, 500, or 503). Returns false only if even the fallback fault
 * does not fit in out_cap. */
[[nodiscard]] bool v380_onvif_handle(const v380_onvif_ctx *ctx,
                                     const char *xml, size_t xml_len,
                                     char *out, size_t out_cap,
                                     size_t *out_len, unsigned *http_status);

#endif /* V380_ONVIF_H */
