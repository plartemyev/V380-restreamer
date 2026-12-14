/* SPDX-License-Identifier: GPL-2.0-only */

/* Media login: cmd 301 request / cmd 401 response, the cmd 303 stream start,
 * and the sound/audio-enable command that follows it (docs/PROTOCOL.md
 * sections 5 and 6, PLAN.md section 8 steps 4-5).
 * The camera may send a 6-byte all-zero ack before the cmd 401 response;
 * the parser classifies the byte stream either way. There is no "go" wait
 * on the LAN path: cmd 303 follows resp401 immediately. No I/O here; the
 * camera state machine drives it. */

#ifndef V380_MEDIA_LOGIN_H
#define V380_MEDIA_LOGIN_H

#include "v380/config.h"

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#define V380_MEDIA_REQ_SIZE 256
#define V380_MEDIA_RESP_SIZE 32
/* Optional all-zero ack the camera may send before cmd 401. */
#define V380_MEDIA_ACK_SIZE 6
/* Largest receive needed to classify: ack || response. */
#define V380_MEDIA_MAX_RX (V380_MEDIA_ACK_SIZE + V380_MEDIA_RESP_SIZE)

#define V380_MEDIA_RESULT_OK 1001u
#define V380_MEDIA_FPS_REQUESTED 20u
/* Audio-related selector at request offset 22 (docs/PROTOCOL.md section 5):
 * 0x1000 matches the official app. It does not gate audio on the tested
 * firmware (0, 0x1000, and 0x1001 all streamed the same audio frames), so
 * every request carries this value and a video-only stream is produced by
 * dropping audio frames locally. */
#define V380_MEDIA_AUDIO_SELECTOR 0x1000u
/* Stream-start token at request offset 4 of cmd 303. */
#define V380_MEDIA_START_TOKEN 0x00003001u
/* Sound/audio-enable command on the media connection (docs/PROTOCOL.md
 * section 6): 16 bytes, command word 0x2101, audio mode 0x1000 (off) or
 * 0x1001 (on) at offset 8. The app sends it 0.2-0.4 s after cmd 303. */
#define V380_MEDIA_CMD_SIZE 16
#define V380_MEDIA_CMD_AUDIO 0x00002101u
#define V380_MEDIA_AUDIO_OFF 0x1000u
#define V380_MEDIA_AUDIO_ON 0x1001u

typedef enum {
    V380_MEDIA_E_OK = 0,
    V380_MEDIA_E_PARAM,
    V380_MEDIA_E_SHORT, /* not enough bytes yet to decide; retry with more */
    V380_MEDIA_E_PARSE  /* the bytes are not [ack] || cmd 401 */
} v380_media_err;

typedef struct {
    uint32_t result;
    uint16_t fps;        /* negotiated FPS (offset 8) */
    uint32_t width;      /* offset 10 */
    uint32_t height;     /* offset 14 */
    uint32_t max_packet; /* offset 18 */
    /* Audio fields of cmd 401: logged, never used to describe the payload.
     * The tested device reports code 0 and 16 bits while sending 8-bit
     * A-law; the frame type decides (docs/PROTOCOL.md sections 8 and 10). */
    uint8_t audio_freq_code; /* offset 22 */
    uint8_t audio_bits;      /* offset 23 */
    uint8_t audio_channels;  /* offset 24 */
} v380_media_response;

/* Lays out the 256-byte cmd 301 request: device id at +4, requested FPS at
 * +12, auth ticket at +14, the audio selector 0x1000 at +22, quality at +26
 * (0 SD / 1 HD), and the 01 01 01 flag triple at +30. */
[[nodiscard]] v380_media_err v380_media_build_request(
    uint32_t device_id, uint32_t ticket, v380_stream_kind quality,
    uint8_t out[V380_MEDIA_REQ_SIZE]);

/* Classifies the bytes received so far as [optional 6-byte zero ack] followed
 * by the 32-byte cmd 401 response. Returns E_SHORT while more bytes are
 * needed (feed again once more data arrived); on E_OK, *consumed is 0 or
 * V380_MEDIA_ACK_SIZE and *resp is parsed. The caller must send cmd 303 only
 * after E_OK with result V380_MEDIA_RESULT_OK. */
[[nodiscard]] v380_media_err v380_media_parse_response(
    const uint8_t *buf, size_t len, v380_media_response *resp,
    size_t *consumed);

/* Lays out the 256-byte cmd 303 stream start: command at +0, the
 * V380_MEDIA_START_TOKEN at +4, zero padding to the end. */
[[nodiscard]] v380_media_err v380_media_build_start(
    uint8_t out[V380_MEDIA_REQ_SIZE]);

/* Lays out the 16-byte sound/audio-enable command: 0x2101 at +0, channel 0
 * at +4, V380_MEDIA_AUDIO_ON or V380_MEDIA_AUDIO_OFF at +8, zero padding. */
void v380_media_build_audio_enable(bool audio_on,
                                   uint8_t out[V380_MEDIA_CMD_SIZE]);

#endif /* V380_MEDIA_LOGIN_H */
