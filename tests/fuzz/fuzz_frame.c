/* SPDX-License-Identifier: GPL-2.0-only */

/* libFuzzer harness for the frame layer (PLAN.md sections 16 and 17, M3):
 * fragment assembly, media-header skip and strided decryption, and H.264
 * Annex-B validation. Inputs are arbitrary bytes; no real camera data is
 * committed (tests/fuzz/corpus holds synthetic seeds only). Harness code is
 * exempt from the Power-of-Ten service rules. */

#include "v380/crypto.h"
#include "v380/frame.h"

#include <stddef.h>
#include <stdint.h>

/* Kept off the stack: the parser may assemble up to V380_FRAME_MAX_SIZE. */
static uint8_t fuzz_assembly[V380_FRAME_MAX_SIZE];

/* One media context per input; the fuzzer drives it through initialization,
 * keying, decryption, and teardown to cover the lifecycle too. */
int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    if ((data == NULL) || (size == 0u)) {
        return 0;
    }
    static v380_frame_parser parser;
    v380_frame_parser_init(&parser, fuzz_assembly, sizeof(fuzz_assembly));
    size_t off = 0;
    uint64_t now_ms = 0;
    for (size_t step = 0; (off < size) && (step < 65536u); step++) {
        v380_frame frame;
        size_t used = 0;
        v380_frame_err rc = v380_frame_feed(&parser, data + off, size - off,
                                            now_ms, &used, &frame);
        if (rc == V380_FRAME_OK) {
            uint8_t key[V380_CRYPTO_MEDIA_KEY_LEN];
            v380_crypto_ecb *ecb = v380_crypto_ecb_new();
            if ((v380_crypto_media_key(0x5a5a5a5au, key) == V380_CRYPTO_OK) &&
                (ecb != NULL)) {
                (void)v380_crypto_ecb_set_key(ecb, key);
                if (v380_frame_decrypt(ecb, frame.data, frame.len) ==
                        V380_FRAME_OK) {
                    v380_h264_info info;
                    (void)v380_frame_h264_parse(
                        frame.data + V380_FRAME_MEDIA_HEADER_SIZE,
                        frame.len - V380_FRAME_MEDIA_HEADER_SIZE, &info);
                    (void)v380_frame_looks_h265(
                        frame.data + V380_FRAME_MEDIA_HEADER_SIZE,
                        frame.len - V380_FRAME_MEDIA_HEADER_SIZE);
                }
            }
            v380_crypto_zero(key, sizeof(key));
            v380_crypto_ecb_free(ecb);
        }
        if (used == 0u) {
            break; /* invalid parameters would otherwise loop */
        }
        off += used;
        now_ms += 10u;
    }
    return 0;
}
