/* SPDX-License-Identifier: GPL-2.0-only */

/* libFuzzer harness for the audio layer (PLAN.md sections 16 and 17, M5):
 * 16-byte media-header parsing, contiguous AES-128-ECB decryption, tail
 * dropping, and PCMA RTP packetization. Inputs are arbitrary bytes; no real
 * camera data is committed (tests/fuzz/corpus_audio holds synthetic seeds
 * only). Harness code is exempt from the Power-of-Ten service rules. */

#include "v380/audio.h"
#include "v380/crypto.h"
#include "v380/frame.h"
#include "v380/rtp.h"

#include <stddef.h>
#include <stdint.h>
#include <string.h>

/* Holds a full-size frame plus extra bytes so the oversize rejection path is
 * reachable without allocating. */
static uint8_t fuzz_buf[V380_AUDIO_FRAME_MAX + 64u];
static uint8_t fuzz_rtp[V380_AUDIO_MAX_PACKETS *
                        (V380_RTP_INTERLEAVED_HEADER + V380_RTP_HEADER_LEN +
                         V380_AUDIO_PACKET_BYTES)];

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    if ((data == NULL) || (size == 0u)) {
        return 0;
    }
    size_t n = (size <= sizeof(fuzz_buf)) ? size : sizeof(fuzz_buf);
    (void)memcpy(fuzz_buf, data, n);

    v380_media_header hdr;
    (void)v380_frame_media_header(fuzz_buf, n, &hdr);
    (void)v380_frame_kind_of(fuzz_buf[0]);
    v380_audio_frame plain_frame;
    (void)v380_audio_decode_plain(fuzz_buf, n, &plain_frame);

    uint8_t key[V380_CRYPTO_MEDIA_KEY_LEN];
    v380_crypto_ecb *ecb = v380_crypto_ecb_new();
    if ((v380_crypto_media_key(0x5a5a5a5au, key) == V380_CRYPTO_OK) &&
        (ecb != NULL)) {
        (void)v380_crypto_ecb_set_key(ecb, key);
        v380_audio_frame frame;
        if (v380_audio_decode(ecb, fuzz_buf, n, &frame) == V380_AUDIO_OK) {
            v380_rtp_buf out = { fuzz_rtp, sizeof(fuzz_rtp), 0u };
            v380_rtp_stream s = { 0x11223344u, 0u, 0u, 2u };
            for (size_t i = 0; i < frame.packets; i++) {
                s.timestamp = v380_rtp_audio_ts_from_us(
                    frame.header.timestamp_ms * 1000u, (uint32_t)i);
                (void)v380_rtp_put_pcma(
                    &out, &s,
                    frame.data + (i * (size_t)V380_AUDIO_PACKET_BYTES),
                    (size_t)V380_AUDIO_PACKET_BYTES);
            }
        }
    }
    v380_crypto_zero(key, sizeof(key));
    v380_crypto_ecb_free(ecb);
    return 0;
}
