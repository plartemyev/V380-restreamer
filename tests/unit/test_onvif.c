/* SPDX-License-Identifier: GPL-2.0-only */

/* Unit tests for ONVIF SOAP 1.2 Device, Media, and PTZ services
 *. */

#include "test_util.h"
#include "v380/onvif.h"
#include "v380/service.h"

#include <stdio.h>
#include <string.h>

static v380_ptz_err g_ptz_rc = V380_PTZ_OK;
static uint32_t g_last_cam = 99u;
static v380_ptz_cmd g_last_cmd = V380_PTZ_STOP;
static uint32_t g_last_stop_ms = 0u;
static unsigned g_move_calls = 0u;
static unsigned g_stop_calls = 0u;

/* PTZ sink so onvif.c can be tested without the full reactor. */
static v380_ptz_err sink_ptz_move(uint32_t camera_index, v380_ptz_cmd cmd,
                                  uint32_t stop_ms)
{
    g_last_cam = camera_index;
    g_last_cmd = cmd;
    g_last_stop_ms = stop_ms;
    g_move_calls++;
    return g_ptz_rc;
}

static v380_ptz_err sink_ptz_stop(uint32_t camera_index)
{
    g_last_cam = camera_index;
    g_stop_calls++;
    return g_ptz_rc;
}

static const v380_onvif_ptz_sink g_ptz_sink = {
    .move = sink_ptz_move,
    .stop = sink_ptz_stop,
};

static v380_camera_config g_cfgs[2];
static v380_camera g_cams[2];
static v380_onvif_ctx g_ctx;
static char g_out[32768];

static void setup_fixture(bool cam0_ptz, bool cam0_audio, bool cam1_audio)
{
    (void)memset(g_cfgs, 0, sizeof(g_cfgs));
    (void)memset(g_cams, 0, sizeof(g_cams));
    (void)snprintf(g_cfgs[0].name, sizeof(g_cfgs[0].name), "front");
    g_cfgs[0].id = 12345u;
    g_cfgs[0].has_stream[V380_STREAM_SD] = true;
    g_cfgs[0].has_stream[V380_STREAM_HD] = true;
    g_cfgs[0].audio = cam0_audio;
    g_cams[0].cfg = &g_cfgs[0];
    g_cams[0].index = 0u;
    g_cams[0].caps_known = true;
    g_cams[0].ptz_cap = cam0_ptz;
    g_cams[0].streams[V380_STREAM_SD].configured = true;
    g_cams[0].streams[V380_STREAM_SD].audio_enabled = cam0_audio;
    g_cams[0].streams[V380_STREAM_SD].stats.stream_ups = 1u;
    g_cams[0].streams[V380_STREAM_HD].configured = true;
    g_cams[0].streams[V380_STREAM_HD].audio_enabled = cam0_audio;
    g_cams[0].streams[V380_STREAM_HD].stats.stream_ups = 1u;

    (void)snprintf(g_cfgs[1].name, sizeof(g_cfgs[1].name), "drive");
    g_cfgs[1].id = 67890u;
    g_cfgs[1].has_stream[V380_STREAM_HD] = true;
    g_cfgs[1].audio = cam1_audio;
    g_cams[1].cfg = &g_cfgs[1];
    g_cams[1].index = 1u;
    g_cams[1].caps_known = true;
    g_cams[1].ptz_cap = false;
    g_cams[1].streams[V380_STREAM_HD].configured = true;
    g_cams[1].streams[V380_STREAM_HD].audio_enabled = cam1_audio;
    g_cams[1].streams[V380_STREAM_HD].stats.stream_ups = 1u;

    g_ctx.cams = g_cams;
    g_ctx.cam_count = 2u;
    g_ctx.ptz = &g_ptz_sink;
    g_ctx.host = "192.0.2.1";
    g_ctx.http_port = 8080u;
    g_ctx.rtsp_port = 8554u;
    g_ctx.version = "0.1.0";
    g_ctx.service = V380_ONVIF_DEVICE;
    g_ptz_rc = V380_PTZ_OK;
    g_move_calls = 0u;
    g_stop_calls = 0u;
}

static unsigned call_soap(v380_onvif_service service, const char *body_inner)
{
    char req[4096];
    g_ctx.service = service;
    int n = snprintf(
        req, sizeof(req),
        "<?xml version=\"1.0\"?><s:Envelope "
        "xmlns:s=\"http://www.w3.org/2003/05/soap-envelope\">"
        "<s:Body>%s</s:Body></s:Envelope>",
        body_inner);
    size_t out_len = 0u;
    unsigned status = 0u;
    CHECK(n > 0);
    CHECK(v380_onvif_handle(&g_ctx, req, (size_t)n, g_out, sizeof(g_out),
                            &out_len, &status));
    CHECK(out_len == strlen(g_out));
    return status;
}

static int device_and_capabilities(void)
{
    setup_fixture(true, true, false);
    CHECK(call_soap(V380_ONVIF_DEVICE, "<tds:GetDeviceInformation/>") == 200u);
    CHECK(strstr(g_out, "<tds:Manufacturer>V380-Restreamer</tds:Manufacturer>") !=
          NULL);
    CHECK(call_soap(V380_ONVIF_DEVICE, "<tds:GetCapabilities/>") == 200u);
    CHECK(strstr(g_out, "http://192.0.2.1:8080/onvif/media_service") != NULL);
    CHECK(strstr(g_out, "http://192.0.2.1:8080/onvif/ptz_service") != NULL);
    CHECK(call_soap(V380_ONVIF_DEVICE, "<tds:GetServices/>") == 200u);
    CHECK(strstr(g_out, "ver20/ptz/wsdl") != NULL);
    CHECK(call_soap(V380_ONVIF_DEVICE, "<tds:GetSystemDateAndTime/>") == 200u);
    CHECK(strstr(g_out, "<tt:DateTimeType>Manual</tt:DateTimeType>") != NULL);
    CHECK(strstr(g_out, "<tt:UTCDateTime>") != NULL);

    /* Without PTZ capability, PTZ endpoint is NOT advertised. */
    setup_fixture(false, true, false);
    CHECK(call_soap(V380_ONVIF_DEVICE, "<tds:GetCapabilities/>") == 200u);
    CHECK(strstr(g_out, "ptz_service") == NULL);
    CHECK(call_soap(V380_ONVIF_DEVICE, "<tds:GetServices/>") == 200u);
    CHECK(strstr(g_out, "ptz_service") == NULL);
    return 0;
}

static int media_profiles_audio_and_uri(void)
{
    setup_fixture(true, true, false);
    CHECK(call_soap(V380_ONVIF_MEDIA, "<trt:GetProfiles/>") == 200u);
    CHECK(strstr(g_out, "token=\"front_sd\"") != NULL);
    CHECK(strstr(g_out, "token=\"front_hd\"") != NULL);
    CHECK(strstr(g_out, "token=\"drive_hd\"") != NULL);
    /* front has audio = on -> G711 64 kbps 8 kHz present; drive = off -> absent. */
    CHECK(strstr(g_out, "token=\"aec_front_sd\"") != NULL);
    CHECK(strstr(g_out, "<tt:Encoding>G711</tt:Encoding>") != NULL);
    CHECK(strstr(g_out, "token=\"aec_drive_hd\"") == NULL);
    /* front has PTZ, drive does not. */
    CHECK(strstr(g_out, "token=\"ptzc_front\"") != NULL);
    CHECK(strstr(g_out, "token=\"ptzc_drive\"") == NULL);

    CHECK(call_soap(V380_ONVIF_MEDIA, "<trt:GetVideoSources/>") == 200u);
    CHECK(strstr(g_out, "token=\"vs_front\"") != NULL);
    CHECK(call_soap(V380_ONVIF_MEDIA, "<trt:GetAudioSources/>") == 200u);
    CHECK(strstr(g_out, "token=\"as_front\"") != NULL);
    CHECK(strstr(g_out, "token=\"as_drive\"") == NULL);
    CHECK(call_soap(V380_ONVIF_MEDIA, "<trt:GetAudioEncoderConfigurations/>") == 200u);
    CHECK(strstr(g_out, "token=\"aec_front_sd\"") != NULL);
    CHECK(call_soap(V380_ONVIF_MEDIA, "<trt:GetAudioEncoderConfiguration>"
                    "<trt:ConfigurationToken>aec_front_sd</trt:ConfigurationToken>"
                    "</trt:GetAudioEncoderConfiguration>") == 200u);
    CHECK(strstr(g_out, "<tt:SampleRate>8</tt:SampleRate>") != NULL);
    CHECK(call_soap(V380_ONVIF_MEDIA, "<trt:GetAudioEncoderConfiguration>"
                    "<trt:ConfigurationToken>aec_drive_hd</trt:ConfigurationToken>"
                    "</trt:GetAudioEncoderConfiguration>") == 400u);
    CHECK(call_soap(V380_ONVIF_MEDIA, "<trt:GetAudioEncoderConfigurationOptions/>") == 200u);
    CHECK(strstr(g_out, "<tt:Encoding>G711</tt:Encoding>") != NULL);

    CHECK(call_soap(V380_ONVIF_MEDIA, "<trt:GetStreamUri><trt:ProfileToken>front_hd"
                    "</trt:ProfileToken></trt:GetStreamUri>") == 200u);
    CHECK(strstr(g_out, "rtsp://192.0.2.1:8554/cam/front/hd") != NULL);
    CHECK(call_soap(V380_ONVIF_MEDIA, "<trt:GetStreamUri><trt:ProfileToken>nope_sd"
                    "</trt:ProfileToken></trt:GetStreamUri>") == 400u);
    return 0;
}

static int ptz_dispatch_and_faults(void)
{
    setup_fixture(true, true, false);
    CHECK(call_soap(V380_ONVIF_PTZ, "<tptz:GetNodes/>") == 200u);
    CHECK(strstr(g_out, "token=\"ptzn_front\"") != NULL);
    CHECK(strstr(g_out, "token=\"ptzn_drive\"") == NULL);
    CHECK(strstr(g_out, "Zoom") == NULL); /* zoom not advertised in v1 */
    CHECK(call_soap(V380_ONVIF_PTZ, "<tptz:GetConfigurations/>") == 200u);
    CHECK(strstr(g_out, "token=\"ptzc_front\"") != NULL);
    CHECK(call_soap(V380_ONVIF_PTZ, "<tptz:GetConfigurationOptions/>") == 200u);

    CHECK(call_soap(V380_ONVIF_PTZ, "<tptz:ContinuousMove>"
                    "<tptz:ProfileToken>front_sd</tptz:ProfileToken>"
                    "<tptz:Velocity><tt:PanTilt x=\"0.7\" y=\"0.0\"/>"
                    "</tptz:Velocity><tptz:Timeout>PT1.2S</tptz:Timeout>"
                    "</tptz:ContinuousMove>") == 200u);
    CHECK((g_move_calls == 1u) && (g_last_cam == 0u) &&
          (g_last_cmd == V380_PTZ_RIGHT) && (g_last_stop_ms == 1200u));

    g_cams[0].ptz.moving = true;
    CHECK(call_soap(V380_ONVIF_PTZ, "<tptz:GetStatus><tptz:ProfileToken>front_sd"
                    "</tptz:ProfileToken></tptz:GetStatus>") == 200u);
    CHECK(strstr(g_out, "<tt:PanTilt>MOVING</tt:PanTilt>") != NULL);

    CHECK(call_soap(V380_ONVIF_PTZ, "<tptz:Stop><tptz:ProfileToken>front_sd"
                    "</tptz:ProfileToken></tptz:Stop>") == 200u);
    CHECK((g_stop_calls == 1u) && (g_last_cam == 0u));

    /* Error mappings: NO_STREAM -> 503, RATE_LIMIT -> 429, UNSUPPORTED -> 400. */
    g_ptz_rc = V380_PTZ_E_NO_STREAM;
    CHECK(call_soap(V380_ONVIF_PTZ, "<tptz:ContinuousMove><tptz:ProfileToken>front_sd"
                    "</tptz:ProfileToken><tptz:Velocity>"
                    "<tt:PanTilt x=\"-0.5\" y=\"0\"/></tptz:Velocity>"
                    "</tptz:ContinuousMove>") == 503u);
    CHECK(strstr(g_out, "StreamNotActive") != NULL);

    g_ptz_rc = V380_PTZ_E_RATE_LIMIT;
    CHECK(call_soap(V380_ONVIF_PTZ, "<tptz:ContinuousMove><tptz:ProfileToken>front_sd"
                    "</tptz:ProfileToken><tptz:Velocity>"
                    "<tt:PanTilt x=\"0\" y=\"0.5\"/></tptz:Velocity>"
                    "</tptz:ContinuousMove>") == 429u);
    CHECK(strstr(g_out, "RateLimited") != NULL);

    g_ptz_rc = V380_PTZ_E_UNSUPPORTED;
    CHECK(call_soap(V380_ONVIF_PTZ, "<tptz:Stop><tptz:ProfileToken>drive_hd"
                    "</tptz:ProfileToken></tptz:Stop>") == 400u);
    CHECK(strstr(g_out, "ActionNotSupported") != NULL);

    /* Malformed XML and DTD rejected with 400 SOAP Fault. */
    size_t out_len = 0u;
    unsigned st = 0u;
    static const char dtd[] =
        "<!DOCTYPE x [<!ENTITY a \"b\">]><s:Envelope><s:Body/></s:Envelope>";
    CHECK(v380_onvif_handle(&g_ctx, dtd, strlen(dtd), g_out, sizeof(g_out),
                            &out_len, &st));
    CHECK((st == 400u) && (strstr(g_out, "s:Fault") != NULL));
    return 0;
}

static int endpoint_binding_and_ptz_gate(void)
{
    setup_fixture(true, true, false);
    /* PTZ actions are rejected on the Device and Media endpoints. */
    CHECK(call_soap(V380_ONVIF_DEVICE, "<tptz:GetNodes/>") == 400u);
    CHECK(strstr(g_out, "ActionNotSupported") != NULL);
    CHECK(call_soap(V380_ONVIF_MEDIA, "<tptz:GetNodes/>") == 400u);
    CHECK(strstr(g_out, "ActionNotSupported") != NULL);
    CHECK(call_soap(V380_ONVIF_DEVICE, "<tptz:ContinuousMove>"
                    "<tptz:ProfileToken>front_sd</tptz:ProfileToken>"
                    "<tptz:Velocity><tt:PanTilt x=\"0.7\" y=\"0.0\"/>"
                    "</tptz:Velocity></tptz:ContinuousMove>") == 400u);
    CHECK(g_move_calls == 0u);
    /* Device and Media actions are rejected on the PTZ endpoint. */
    CHECK(call_soap(V380_ONVIF_PTZ, "<tds:GetDeviceInformation/>") == 400u);
    CHECK(strstr(g_out, "ActionNotSupported") != NULL);
    CHECK(call_soap(V380_ONVIF_PTZ, "<trt:GetProfiles/>") == 400u);
    CHECK(strstr(g_out, "GetProfilesResponse") == NULL);
    /* PTZ actions naming a camera without PTZ capability fault locally. */
    CHECK(call_soap(V380_ONVIF_PTZ, "<tptz:GetStatus>"
                    "<tptz:ProfileToken>drive_hd</tptz:ProfileToken>"
                    "</tptz:GetStatus>") == 400u);
    CHECK(strstr(g_out, "ActionNotSupported") != NULL);
    CHECK(call_soap(V380_ONVIF_PTZ, "<tptz:ContinuousMove>"
                    "<tptz:ProfileToken>drive_hd</tptz:ProfileToken>"
                    "<tptz:Velocity><tt:PanTilt x=\"0.7\" y=\"0.0\"/>"
                    "</tptz:Velocity></tptz:ContinuousMove>") == 400u);
    CHECK(g_move_calls == 0u);
    CHECK(call_soap(V380_ONVIF_PTZ, "<tptz:Stop><tptz:ProfileToken>drive_hd"
                    "</tptz:ProfileToken></tptz:Stop>") == 400u);
    CHECK(g_stop_calls == 0u);
    return 0;
}

/* The largest documented profile set (16 cameras x SD+HD, audio and PTZ,
 * 64-character names) must still fit the HTTP response buffer. */
static int max_profiles_fit(void)
{
    static v380_camera_config cfgs[V380_CONFIG_MAX_CAMERAS];
    static v380_camera cams[V380_CONFIG_MAX_CAMERAS];
    static char out[(128u * 1024u) - 512u];
    (void)memset(cfgs, 0, sizeof(cfgs));
    (void)memset(cams, 0, sizeof(cams));
    for (size_t i = 0u; i < V380_CONFIG_MAX_CAMERAS; i++) {
        int n = snprintf(cfgs[i].name, sizeof(cfgs[i].name), "cam%02zu", i);
        CHECK((n > 0) && ((size_t)n < (size_t)V380_CONFIG_NAME_MAX));
        (void)memset(cfgs[i].name + (size_t)n, 'x',
                     (size_t)V380_CONFIG_NAME_MAX - (size_t)n);
        cfgs[i].name[V380_CONFIG_NAME_MAX] = '\0';
        cfgs[i].id = (uint32_t)(1000u + i);
        cfgs[i].has_stream[V380_STREAM_SD] = true;
        cfgs[i].has_stream[V380_STREAM_HD] = true;
        cfgs[i].audio = true;
        cams[i].cfg = &cfgs[i];
        cams[i].ptz_cap = true;
        for (size_t q = 0u; q < (size_t)V380_STREAM_COUNT; q++) {
            cams[i].streams[q].configured = true;
            cams[i].streams[q].audio_enabled = true;
            cams[i].streams[q].stats.stream_ups = 1u;
        }
    }
    v380_onvif_ctx ctx = {
        .cams = cams,
        .cam_count = V380_CONFIG_MAX_CAMERAS,
        .ptz = &g_ptz_sink,
        .host = "192.0.2.1",
        .http_port = 8080u,
        .rtsp_port = 8554u,
        .version = "1.0.0",
        .service = V380_ONVIF_MEDIA,
    };
    static const char req[] =
        "<?xml version=\"1.0\"?><s:Envelope "
        "xmlns:s=\"http://www.w3.org/2003/05/soap-envelope\"><s:Body>"
        "<trt:GetProfiles/></s:Body></s:Envelope>";
    size_t len = 0u;
    unsigned status = 0u;
    CHECK(v380_onvif_handle(&ctx, req, strlen(req), out, sizeof(out), &len,
                            &status));
    CHECK((status == 200u) &&
          (strstr(out, "</trt:GetProfilesResponse>") != NULL));
    CHECK(len > 65024u);
    return 0;
}

int main(void)
{
    RUN(device_and_capabilities);
    RUN(media_profiles_audio_and_uri);
    RUN(ptz_dispatch_and_faults);
    RUN(endpoint_binding_and_ptz_gate);
    RUN(max_profiles_fit);
    return test_report();
}
