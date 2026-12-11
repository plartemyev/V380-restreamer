/* SPDX-License-Identifier: GPL-2.0-only */

/* Audio frame unit tests (PLAN.md sections 8 step 7, 10.3, 17;
 * docs/PROTOCOL.md section 8): 16-byte plaintext media header, contiguous
 * AES-128-ECB decryption (not video stride), partial-block and
 * partial-packet tail dropping, silence passthrough, and error paths. All
 * inputs are synthetic. */

#include "test_util.h"
#include "v380/audio.h"
#include "v380/crypto.h"
#include "v380/endian.h"

#include <string.h>

static void write_header(uint8_t *buf, uint32_t frame_id, uint16_t type,
                         uint16_t rate_hint, uint64_t ts_ms)
{
    v380_wr_le32(buf + 0u, frame_id);
    v380_wr_le16(buf + 4u, type);
    v380_wr_le16(buf + 6u, rate_hint);
    v380_wr_le32(buf + 8u, (uint32_t)(ts_ms & 0xffffffffu));
    v380_wr_le32(buf + 12u, (uint32_t)(ts_ms >> 32u));
}

/* Standard 496-byte (16 + 480) type-0x1a frame: header stays intact, 480
 * contiguous ciphertext bytes decrypt to three 160-byte PCMA packets. */
static int decode_standard_frame(void)
{
    uint8_t key[16];
    uint8_t frame[V380_FRAME_MEDIA_HEADER_SIZE + 480u];
    uint8_t plain[480u];
    uint8_t enc[480u];
    const uint64_t ts = UINT64_C(1700000123456);
    CHECK(v380_crypto_media_key(0x12345678u, key) == V380_CRYPTO_OK);
    write_header(frame, 42u, V380_FRAME_TYPE_AUDIO, 8000u, ts);
    for (size_t i = 0; i < sizeof(plain); i++) {
        plain[i] = (uint8_t)(i * 11u + 5u);
    }
    CHECK(v380_crypto_aes128_ecb_encrypt(key, plain, sizeof(plain), enc) ==
          V380_CRYPTO_OK);
    (void)memcpy(frame + V380_FRAME_MEDIA_HEADER_SIZE, enc, sizeof(enc));

    v380_crypto_ecb *ecb = v380_crypto_ecb_new();
    CHECK(ecb != NULL);
    v380_audio_frame out;
    /* Unkeyed context fails with E_CRYPTO. */
    CHECK(v380_audio_decode(ecb, frame, sizeof(frame), &out) ==
          V380_AUDIO_E_CRYPTO);
    CHECK(v380_crypto_ecb_set_key(ecb, key) == V380_CRYPTO_OK);
    CHECK(v380_audio_decode(ecb, frame, sizeof(frame), &out) == V380_AUDIO_OK);
    CHECK(out.packets == 3u);
    CHECK(out.data == frame + V380_FRAME_MEDIA_HEADER_SIZE);
    CHECK(memcmp(out.data, plain, sizeof(plain)) == 0);
    CHECK(out.header.frame_id == 42u);
    CHECK(out.header.media_type == V380_FRAME_TYPE_AUDIO);
    CHECK(out.header.rate_hint == 8000u);
    CHECK(out.header.timestamp_ms == ts);
    v380_crypto_ecb_free(ecb);
    return 0;
}

/* Trailing partial AES block and trailing partial 20 ms packet are dropped
 * while the whole packets ahead of them still decode. */
static int decode_drops_partial_tails(void)
{
    uint8_t key[16];
    uint8_t frame[V380_FRAME_MEDIA_HEADER_SIZE + 352u + 7u];
    uint8_t plain[352u]; /* 22 AES blocks = 2 packets (320) + 32 trailing */
    uint8_t enc[352u];
    CHECK(v380_crypto_media_key(0xaabbccddu, key) == V380_CRYPTO_OK);
    write_header(frame, 9u, V380_FRAME_TYPE_AUDIO, 0u, 99u);
    (void)memset(plain, 0x55, sizeof(plain)); /* A-law silence is valid */
    CHECK(v380_crypto_aes128_ecb_encrypt(key, plain, sizeof(plain), enc) ==
          V380_CRYPTO_OK);
    (void)memcpy(frame + V380_FRAME_MEDIA_HEADER_SIZE, enc, sizeof(enc));
    (void)memset(frame + V380_FRAME_MEDIA_HEADER_SIZE + sizeof(enc), 0xaa, 7u);

    v380_crypto_ecb *ecb = v380_crypto_ecb_new();
    CHECK(ecb != NULL);
    CHECK(v380_crypto_ecb_set_key(ecb, key) == V380_CRYPTO_OK);
    v380_audio_frame out;
    CHECK(v380_audio_decode(ecb, frame, sizeof(frame), &out) == V380_AUDIO_OK);
    CHECK(out.packets == 2u);
    CHECK(memcmp(out.data, plain, 2u * V380_AUDIO_PACKET_BYTES) == 0);
    /* The 7-byte partial AES tail beyond block 22 was left untouched. */
    for (size_t i = 0; i < 7u; i++) {
        CHECK(frame[V380_FRAME_MEDIA_HEADER_SIZE + sizeof(enc) + i] == 0xaa);
    }
    v380_crypto_ecb_free(ecb);
    return 0;
}

/* Boundary sizes and error statuses. */
static int decode_boundaries_and_errors(void)
{
    uint8_t key[16];
    static uint8_t buf[V380_AUDIO_FRAME_MAX + 16u];
    v380_audio_frame out;
    CHECK(v380_crypto_media_key(1u, key) == V380_CRYPTO_OK);
    v380_crypto_ecb *ecb = v380_crypto_ecb_new();
    CHECK(ecb != NULL);
    CHECK(v380_crypto_ecb_set_key(ecb, key) == V380_CRYPTO_OK);

    (void)memset(buf, 0xd5, sizeof(buf));
    /* Parameter validation. */
    CHECK(v380_audio_decode(NULL, buf, V380_AUDIO_FRAME_MIN, &out) ==
          V380_AUDIO_E_PARAM);
    CHECK(v380_audio_decode(ecb, NULL, V380_AUDIO_FRAME_MIN, &out) ==
          V380_AUDIO_E_PARAM);
    CHECK(v380_audio_decode(ecb, buf, V380_AUDIO_FRAME_MIN, NULL) ==
          V380_AUDIO_E_PARAM);

    /* Too small to hold one packet (16 + 159) or no header at all. */
    CHECK(v380_audio_decode(ecb, buf, 0u, &out) == V380_AUDIO_E_MALFORMED);
    CHECK(v380_audio_decode(ecb, buf, V380_FRAME_MEDIA_HEADER_SIZE, &out) ==
          V380_AUDIO_E_MALFORMED);
    CHECK(v380_audio_decode(ecb, buf, V380_AUDIO_FRAME_MIN - 1u, &out) ==
          V380_AUDIO_E_MALFORMED);
    /* Exact minimum (176 bytes -> 1 packet) and maximum (1024 bytes -> 6). */
    CHECK(v380_audio_decode(ecb, buf, V380_AUDIO_FRAME_MIN, &out) ==
          V380_AUDIO_OK);
    CHECK(out.packets == 1u);
    CHECK(v380_audio_decode(ecb, buf, V380_AUDIO_FRAME_MAX, &out) ==
          V380_AUDIO_OK);
    CHECK(out.packets == V380_AUDIO_MAX_PACKETS);
    CHECK(out.packets == 6u);
    /* One byte over V380_AUDIO_FRAME_MAX is oversize. */
    CHECK(v380_audio_decode(ecb, buf, V380_AUDIO_FRAME_MAX + 1u, &out) ==
          V380_AUDIO_E_OVERSIZE);
    v380_crypto_ecb_free(ecb);
    return 0;
}

/* Legacy plaintext firmware (device_version <= 30, docs/PROTOCOL.md 7.3):
 * audio payload behind the 16-byte media header is unencrypted A-law. */
static int decode_plaintext_frame(void)
{
    uint8_t frame[V380_FRAME_MEDIA_HEADER_SIZE + 480u + 13u];
    const uint64_t ts = UINT64_C(1700000999888);
    write_header(frame, 77u, V380_FRAME_TYPE_AUDIO, 16u, ts);
    for (size_t i = 0; i < 480u + 13u; i++) {
        frame[V380_FRAME_MEDIA_HEADER_SIZE + i] = (uint8_t)(0x55u ^ (i & 0x80u));
    }
    v380_audio_frame out;
    CHECK(v380_audio_decode_plain(NULL, sizeof(frame), &out) ==
          V380_AUDIO_E_PARAM);
    CHECK(v380_audio_decode_plain(frame, sizeof(frame), NULL) ==
          V380_AUDIO_E_PARAM);
    CHECK(v380_audio_decode_plain(frame, V380_AUDIO_FRAME_MIN - 1u, &out) ==
          V380_AUDIO_E_MALFORMED);
    CHECK(v380_audio_decode_plain(frame, V380_AUDIO_FRAME_MAX + 1u, &out) ==
          V380_AUDIO_E_OVERSIZE);
    CHECK(v380_audio_decode_plain(frame, sizeof(frame), &out) == V380_AUDIO_OK);
    CHECK(out.packets == 3u);
    CHECK(out.data == frame + V380_FRAME_MEDIA_HEADER_SIZE);
    CHECK(out.header.frame_id == 77u);
    CHECK(out.header.media_type == V380_FRAME_TYPE_AUDIO);
    CHECK(out.header.rate_hint == 16u);
    CHECK(out.header.timestamp_ms == ts);
    for (size_t i = 0; i < 480u; i++) {
        CHECK(out.data[i] == (uint8_t)(0x55u ^ (i & 0x80u)));
    }
    return 0;
}

int main(void)
{
    RUN(decode_standard_frame);
    RUN(decode_drops_partial_tails);
    RUN(decode_boundaries_and_errors);
    RUN(decode_plaintext_frame);
    return test_report();
}
