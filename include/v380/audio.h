/* SPDX-License-Identifier: GPL-2.0-only */

/* Audio frame layer (docs/PROTOCOL.md section 8): the type-0x1a frame of the
 * tested v31 firmware, G.711 A-law (PCMA), 8 kHz mono, in 60 ms frames.
 *
 * A frame is the 16-byte plaintext media header followed by one contiguous
 * AES-128-ECB run under the stream's media key, never the 64/80-byte video
 * stride. The decrypted payload is repacketized into 160-byte (20 ms) RTP
 * packets. The cmd 401 audio fields do not describe the payload and are not
 * consulted; the frame type decides.
 *
 * Audio is best-effort: a malformed length or a failed decryption drops the
 * frame with an error status and never affects video. Nothing allocates. */

#ifndef V380_AUDIO_H
#define V380_AUDIO_H

#include "v380/crypto.h"
#include "v380/frame.h"

#include <stddef.h>
#include <stdint.h>

/* Largest accepted audio frame, media header included: the tested firmware
 * sends 496 bytes and asks for at least 1 KiB. */
#define V380_AUDIO_FRAME_MAX ((size_t)1024u)
/* One RTP packet: 20 ms of G.711 at 8 kHz (docs/PROTOCOL.md section 8.3). */
#define V380_AUDIO_PACKET_BYTES ((size_t)160u)
/* Packets the largest frame holds; a remainder below one packet is a
 * dropped tail, as a partial AES block is. */
#define V380_AUDIO_MAX_PACKETS                                                 \
    ((V380_AUDIO_FRAME_MAX - V380_FRAME_MEDIA_HEADER_SIZE) /                   \
     V380_AUDIO_PACKET_BYTES)
/* Smallest frame that still carries one whole packet. */
#define V380_AUDIO_FRAME_MIN                                                   \
    (V380_FRAME_MEDIA_HEADER_SIZE + V380_AUDIO_PACKET_BYTES)

typedef enum {
    V380_AUDIO_OK = 0, /* decrypted; *out describes the A-law payload */
    V380_AUDIO_E_PARAM,
    V380_AUDIO_E_MALFORMED, /* no whole 20 ms packet behind the header */
    V380_AUDIO_E_OVERSIZE,  /* larger than V380_AUDIO_FRAME_MAX */
    V380_AUDIO_E_CRYPTO     /* the context has no key, or libcrypto failed */
} v380_audio_err;

typedef struct {
    const uint8_t *data;       /* decrypted A-law payload, whole packets */
    size_t packets;            /* data holds packets * 160 bytes */
    v380_media_header header;  /* the plaintext media header */
} v380_audio_frame;

/* Decrypts one assembled type-0x1a frame in place. Only whole 16-byte
 * blocks are decrypted and only whole 20 ms packets are published: a
 * trailing partial block or packet is dropped, the specification's rule for
 * audio. The frame must hold at least one packet. */
[[nodiscard]] v380_audio_err v380_audio_decode(v380_crypto_ecb *ecb,
                                               uint8_t *data, size_t len,
                                               v380_audio_frame *out);

/* Decodes one unencrypted type-0x1a frame for legacy plaintext firmware
 * (auth device_version <= 30, docs/PROTOCOL.md section 7.3). Validates frame
 * bounds, parses the 16-byte media header, and publishes whole 20 ms packets
 * without decryption. */
[[nodiscard]] v380_audio_err v380_audio_decode_plain(const uint8_t *data,
                                                     size_t len,
                                                     v380_audio_frame *out);

#endif /* V380_AUDIO_H */
