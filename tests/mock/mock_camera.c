/* SPDX-License-Identifier: GPL-2.0-only */

/* Test-only mock V380 camera endpoint (PLAN.md section 17). Serves the full
 * documented handshake on loopback, dispatching each connection by its
 * leading command so parallel cameras/streams interleave freely:
 *
 *   - cmd 1167: validates the envelope layout (and decrypts it when the
 *     test script exports MOCK_PASSWORD), replies 256 bytes (1168) with the
 *     configured result code and a synthetic ticket.
 *   - cmd 377: validates the ticket, replies 16 bytes (477), then keeps the
 *     connection open as the control channel and validates 16-byte 0xbc
 *     heartbeats (printing "ctrl_hb" or "badctrl").
 *   - cmd 301: validates the ticket, selector (0x1000), and quality,
 *     optionally sends the 6-byte zero ack, replies 32 bytes (401) with
 *     synthetic negotiated values, then validates cmd 303, reports the
 *     sound/audio-enable command that follows it, and sends H.264
 *     frames from the synthetic clip in mock_clip.h: a spec-layout 16-byte
 *     media header, then Annex-B access units (SPS/PPS and IDR every tenth
 *     unit, non-IDR slices in between), encrypted with the derived media key
 *     over 64 of every 80 bytes and split into fragments. In stream mode,
 *     interleaves 60 ms type-0x1a G.711 A-law audio frames (16-byte media
 *     header + 480 bytes contiguous AES-128-ECB) on a 10 ms monotonic tick.
 *
 * Modes: normal | ack | close | truncate | early | noprelogin |
 * badprelogin | ctrlclose | badmedia | badframe | h265 | earlymedia | v30 | delay:<ms> |
 * mediadelay:<ms> | stream[:<frames>] | heavy[:<frames>]. Optional 4th
 * argument selects stream-mode audio:
 * tone (default) | silence | malformed | legacy | stop | none.
 * The default modes send three video frames at 100 ms and close; "stream"
 * plays the clip looped at 20 fps for 400 frames (or the given count,
 * 0 = continuous until closed/SIGTERM, 1..100000) with real-time 60 ms audio
 * so RTSP clients can attach, then closes and the service reconnects.
 * "heavy" appends a valid H.264 Filler Data NAL to bring each frame to 64 KiB
 * (~1.3 MiB/s) for backpressure testing. "h265" sends one synthetic H.265
 * parameter-set access unit instead, for the unsupported-codec path. Prints
 * "ready <port>" once bound (port 0 picks an ephemeral port), "media_done
 * quality=<n>" after each validated cmd 303, "frames_done quality=<n>"
 * after the synthetic frames, and "bad<what>" lines on protocol
 * violations. Serves concurrent connections (parallel SD+HD / multi-camera)
 * until SIGTERM.
 *
 * Harness code: follows the Power-of-Ten rules where practical and uses
 * plain assert(). No real device data; synthetic fields only. */

#include "v380/crypto.h"

#include "mock_clip.h"

#include <arpa/inet.h>
#include <assert.h>
#include <errno.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <pthread.h>
#include <signal.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <time.h>
#include <unistd.h>

#define AUTH_REQ_SIZE 520
#define AUTH_RESP_SIZE 256
#define AUTH_KEY_LEN 16
#define AUTH_CT_LEN 48
/* Absolute offset of the random key in cmd 1167 (docs/PROTOCOL.md 3.1). */
#define AUTH_ENVELOPE_OFFSET 81
#define LOGIN_REQ_SIZE 256
#define MEDIA_RESP_SIZE 32
#define MEDIA_START_TOKEN 0x00003001u
#define MEDIA_AUDIO_SELECTOR 0x1000u
#define MAX_WORKERS 64
#define RECV_TIMEOUT_SEC 5
#define FRAMES_SENT 3
#define STREAM_FRAMES 400 /* 20 s of clip at 20 fps */
#define STREAM_MAX_FRAMES 100000
#define HEAVY_AU_BYTES 65536u
#define MEDIA_HEADER_SIZE 16
#define AUDIO_LEGACY_HEADER_SIZE 20
#define AUDIO_PAYLOAD_BYTES 480 /* 60 ms of 8 kHz G.711 A-law */
#define AUDIO_STOP_FRAMES 15    /* ~0.9 s before the "stop" variant goes silent */
#define FRAGMENT_HEADER_SIZE 12
#define FRAGMENT_PAYLOAD_SMALL 100u
#define FRAGMENT_PAYLOAD_LARGE 1024u
/* The media header plus the largest access unit (heavy filler or clip). */
#define FRAME_SCRATCH (MEDIA_HEADER_SIZE + HEAVY_AU_BYTES + 2048u)
/* The ticket every 1168 response carries; 377/301 must echo it. */
#define MOCK_TICKET 0x5a5a5a5au
/* Synthetic Unix epoch ms base for media headers (docs/PROTOCOL.md 7/8). */
#define MOCK_EPOCH_MS UINT64_C(1700000000000)

/* Legacy password-envelope key shared with the service (PROTOCOL 3.1). */
static const char mock_envelope_key[AUTH_KEY_LEN + 1] = "macrovideo+*#!^@";
/* MOCK_PASSWORD makes the mock decrypt and check the 1167 envelope. The
 * integration scripts export the synthetic password they placed in the
 * password file; without it only the layout is checked. */
static const char *mock_password = NULL;
static bool mock_no_ptz = false;
static volatile sig_atomic_t g_stop = 0;

static void on_signal(int signo)
{
    (void)signo;
    g_stop = 1;
}

typedef enum {
    MODE_NORMAL = 0,
    MODE_ACK,        /* send the 6-byte zero ack before resp401 */
    MODE_CLOSE,      /* close after reading the current phase's request */
    MODE_TRUNCATE,   /* send half the current phase's response, then close */
    MODE_EARLY_CLOSE,/* close immediately after accept, before the request */
    MODE_NOPRELOGIN, /* close the prelogin connection without a response */
    MODE_BAD_PRELOGIN,  /* 477 with a failure result */
    MODE_CTRL_CLOSE,    /* close the control connection shortly after 477 */
    MODE_BAD_MEDIA,     /* 401 with a failure result */
    MODE_BAD_FRAME,     /* invalid header/control bytes before the frames */
    MODE_H265,          /* one synthetic H.265 parameter-set access unit */
    MODE_EARLY_MEDIA,   /* send 0x5b control + frame 0 before cmd 303 */
    MODE_V30,           /* legacy device_version=30 plaintext video + audio */
    MODE_STREAM,        /* play the clip looped at 20 fps, then close */
    MODE_HEAVY,         /* stream with 64 KiB filler NALs for backpressure */
} mock_mode;

typedef enum {
    AUDIO_TONE = 0,  /* 400 Hz G.711 A-law tone in 496-byte 0x1a frames */
    AUDIO_SILENCE,   /* 0x55 A-law silence in 496-byte 0x1a frames */
    AUDIO_MALFORMED, /* short 116-byte 0x1a frames (< 176-byte minimum) */
    AUDIO_LEGACY,    /* type-0x16 frames with a 20-byte header */
    AUDIO_STOP,      /* valid tone for ~0.9 s, then audio stops */
    AUDIO_NONE,      /* no audio frames at all */
} mock_audio_mode;

static mock_mode mode = MODE_NORMAL;
static mock_audio_mode audio_mode = AUDIO_TONE;
static int extra_delay_ms = 0;      /* delay before every response */
static int media_delay_ms = 0;      /* delay before the 401 response */
static int stream_frames = STREAM_FRAMES;

static uint32_t rd_le32(const uint8_t *p)
{
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) | ((uint32_t)p[2] << 16) |
           ((uint32_t)p[3] << 24);
}

static void wr_le32(uint8_t *p, uint32_t v)
{
    p[0] = (uint8_t)(v & 0xffu);
    p[1] = (uint8_t)((v >> 8) & 0xffu);
    p[2] = (uint8_t)((v >> 16) & 0xffu);
    p[3] = (uint8_t)((v >> 24) & 0xffu);
}

static void wr_le16(uint8_t *p, uint16_t v)
{
    p[0] = (uint8_t)(v & 0xffu);
    p[1] = (uint8_t)((v >> 8) & 0xffu);
}

static void wr_le64(uint8_t *p, uint64_t v)
{
    wr_le32(p, (uint32_t)(v & 0xffffffffu));
    wr_le32(p + 4, (uint32_t)(v >> 32u));
}

static uint64_t monotonic_ms(void)
{
    struct timespec ts;
    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0) {
        return 0u;
    }
    return ((uint64_t)ts.tv_sec * 1000u) + ((uint64_t)ts.tv_nsec / 1000000u);
}

/* ITU-T G.711 A-law encoding of a 16-bit signed linear PCM sample. */
static uint8_t alaw_encode(int16_t sample)
{
    uint8_t sign = (sample >= 0) ? 0x80u : 0x00u;
    int mag = (sample < 0) ? -(int)sample : (int)sample;
    if (mag > 32767) {
        mag = 32767;
    }
    uint8_t out;
    if (mag < 256) {
        out = (uint8_t)(sign | (uint8_t)((mag >> 4) & 0x0f));
    } else {
        int seg = 7;
        while ((seg > 1) && ((mag & (1 << (seg + 7))) == 0)) {
            seg--;
        }
        uint8_t mant = (uint8_t)((mag >> (seg + 3)) & 0x0f);
        out = (uint8_t)(sign | (uint8_t)(seg << 4) | mant);
    }
    return (uint8_t)(out ^ 0x55u);
}

/* Writes the 16-byte plaintext media header (docs/PROTOCOL.md section 7/8). */
static void write_media_header(uint8_t *hdr, uint32_t frame_id, uint16_t type,
                               uint16_t rate_hint, uint64_t ts_ms)
{
    wr_le32(hdr + 0, frame_id);
    wr_le16(hdr + 4, type);
    wr_le16(hdr + 6, rate_hint);
    wr_le64(hdr + 8, ts_ms);
}

static void build_auth_response(uint8_t *r, uint32_t result, uint32_t device_id)
{
    memset(r, 0, AUTH_RESP_SIZE);
    wr_le32(r + 0, 1168u);
    wr_le32(r + 4, result);
    wr_le32(r + 8, 7u); /* result value */
    r[12] = (mode == MODE_V30) ? 30u : 31u; /* device version */
    wr_le32(r + 13, MOCK_TICKET);
    wr_le32(r + 17, 0xa5a5a5a5u); /* session (synthetic) */
    r[21] = 1u; /* device type */
    r[22] = 2u; /* camera type */
    r[25] = 1u; /* domain exists */
    r[26] = 0u; /* reserved */
    memcpy(r + 27, "mock.example", 12u);
    wr_le32(r + 59, device_id);
    r[63] = 1u; /* channels */
    r[64] = 1u; /* audio capable */
    r[65] = 1u; /* video capable */
    r[66] = 0u; /* no speak */
    r[67] = (uint8_t)(mock_no_ptz ? 0u : 1u); /* ptz capable */
    r[71 + 7] = 3u;   /* light bits */
    r[71 + 9] = 1u;   /* starlight */
    r[71 + 12] = 10u; /* zoom */
    r[71 + 14] = (uint8_t)(mock_no_ptz ? 0u : 2u); /* ptz type */
}

static void build_media_response(uint8_t *r, uint32_t result,
                                 uint32_t quality)
{
    memset(r, 0, MEDIA_RESP_SIZE);
    wr_le32(r + 0, 401u);
    wr_le32(r + 4, result);
    wr_le16(r + 8, 20u); /* negotiated FPS */
    if (quality == 1u) {
        wr_le32(r + 10, 1280u);
        wr_le32(r + 14, 720u);
    } else {
        wr_le32(r + 10, 640u);
        wr_le32(r + 14, 360u);
    }
    wr_le32(r + 18, 1400u); /* max packet size */
    r[22] = 0u;             /* audio frequency code */
    r[23] = 16u;            /* real v31 reports 16; not the 8-bit A-law width */
    r[24] = 1u;             /* audio channels */
}

/* Reads exactly len bytes or gives up after the socket timeout. */
static int read_exact(int fd, uint8_t *buf, size_t len)
{
    size_t got = 0;
    while (got < len) {
        if (g_stop != 0) {
            return -1;
        }
        ssize_t r = read(fd, buf + got, len - got);
        if (r < 0) {
            if (errno == EINTR) {
                continue;
            }
            return -1;
        }
        if (r == 0) {
            return -1;
        }
        got += (size_t)r;
    }
    return 0;
}

static int write_all(int fd, const uint8_t *buf, size_t len)
{
    size_t sent = 0;
    while (sent < len) {
        if (g_stop != 0) {
            return -1;
        }
        ssize_t w = write(fd, buf + sent, len - sent);
        if (w < 0) {
            if (errno == EINTR) {
                continue;
            }
            return -1;
        }
        sent += (size_t)w;
    }
    return 0;
}

static void sleep_ms(int ms)
{
    struct timespec ts = { .tv_sec = ms / 1000, .tv_nsec = (ms % 1000) *
                                                             1000000L };
    (void)nanosleep(&ts, NULL);
}

/* Decrypts the 1167 envelope (random key, then the fixed key) when the test
 * exported MOCK_PASSWORD, and compares the zero-padded plaintext. req holds
 * the request after its leading 4-byte command. */
static bool verify_envelope(const uint8_t *req, const char *password)
{
    const uint8_t *random_key = req + (AUTH_ENVELOPE_OFFSET - 4);
    const uint8_t *ciphertext = random_key + AUTH_KEY_LEN;
    uint8_t fixed_ct[AUTH_CT_LEN];
    uint8_t block[AUTH_CT_LEN];
    size_t n = strlen(password);
    if (n > AUTH_CT_LEN) {
        return false;
    }
    if (v380_crypto_aes128_ecb_decrypt(random_key, ciphertext, AUTH_CT_LEN,
                                       fixed_ct) != V380_CRYPTO_OK) {
        return false;
    }
    if (v380_crypto_aes128_ecb_decrypt((const uint8_t *)mock_envelope_key,
                                       fixed_ct, AUTH_CT_LEN, block) !=
        V380_CRYPTO_OK) {
        return false;
    }
    bool ok = memcmp(block, password, n) == 0;
    for (size_t i = n; ok && (i < AUTH_CT_LEN); i++) {
        ok = block[i] == 0u;
    }
    memset(fixed_ct, 0, sizeof(fixed_ct));
    memset(block, 0, sizeof(block));
    return ok;
}

/* Auth phase: the 520-byte cmd 1167 arrived; validate and answer 1168. */
static void handle_auth(int fd, uint32_t result, const uint8_t *cmd)
{
    uint8_t req[AUTH_REQ_SIZE - 4];
    uint8_t resp[AUTH_RESP_SIZE];
    if (read_exact(fd, req, sizeof(req)) != 0) {
        return;
    }
    assert(rd_le32(cmd) == 1167u);
    if ((rd_le32(req + 0) != 120u) || (req[4] != 0x1f)) {
        printf("badauth\n");
        fflush(stdout);
        return;
    }
    uint32_t device_id = rd_le32(req + 9); /* absolute offset 13 */
    /* Rejection scenarios deliberately use a non-1001 result; only a
     * successful auth is expected to carry the synthetic password. */
    if ((result == 1001u) && (mock_password != NULL) &&
        !verify_envelope(req, mock_password)) {
        printf("badpassword\n");
        fflush(stdout);
        return;
    }
    if (extra_delay_ms > 0) {
        sleep_ms(extra_delay_ms);
    }
    if (mode == MODE_CLOSE) {
        return; /* close after reading the request */
    }
    build_auth_response(resp, result, device_id);
    size_t n = (mode == MODE_TRUNCATE) ? AUTH_RESP_SIZE / 2 : AUTH_RESP_SIZE;
    (void)write_all(fd, resp, n);
}

/* Prelogin phase: the 256-byte cmd 377 arrived; validate and answer 477. */
static void handle_prelogin(int fd, const uint8_t *cmd)
{
    uint8_t req[LOGIN_REQ_SIZE - 4];
    uint8_t resp[16];
    if (read_exact(fd, req, sizeof(req)) != 0) {
        return;
    }
    assert(rd_le32(cmd) == 377u);
    if (rd_le32(req + 4) != MOCK_TICKET) {
        printf("badticket\n");
        fflush(stdout);
        return;
    }
    if (mode == MODE_NOPRELOGIN) {
        return; /* documented failure: no 477 at all */
    }
    if (extra_delay_ms > 0) {
        sleep_ms(extra_delay_ms);
    }
    if (mode == MODE_CLOSE) {
        return;
    }
    memset(resp, 0, sizeof(resp));
    wr_le32(resp + 0, 477u);
    uint32_t result = (mode == MODE_BAD_PRELOGIN) ? 1002u : 1001u;
    wr_le32(resp + 4, result);
    size_t n = (mode == MODE_TRUNCATE) ? 8u : 16u;
    if (write_all(fd, resp, n) != 0) {
        return;
    }
    if ((mode == MODE_BAD_PRELOGIN) || (mode == MODE_TRUNCATE)) {
        return;
    }
    if (mode == MODE_CTRL_CLOSE) {
        sleep_ms(150);
        return;
    }
    /* Keep the 377/477 connection open as the control channel and validate
     * incoming 16-byte 0xbc heartbeats until peer close or SIGTERM. */
    struct timeval tv = { .tv_sec = 0, .tv_usec = 200000 };
    (void)setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    static const uint8_t exp_hb[16] = {
        0xbc, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    };
    uint8_t hb[16];
    size_t have = 0;
    while (g_stop == 0) {
        ssize_t r = read(fd, hb + have, sizeof(hb) - have);
        if (r < 0) {
            if ((errno == EINTR) || (errno == EAGAIN) || (errno == EWOULDBLOCK)) {
                continue;
            }
            return;
        }
        if (r == 0) {
            return;
        }
        have += (size_t)r;
        if (have == sizeof(hb)) {
            if (memcmp(hb, exp_hb, sizeof(exp_hb)) == 0) {
                printf("ctrl_hb\n");
            } else {
                printf("badctrl\n");
            }
            fflush(stdout);
            have = 0;
        }
    }
}

/* Loads clip access unit index (the clip is looped) behind the 16-byte
 * spec media header; *key tells whether the unit carries an IDR slice. The
 * header is non-zero (frame_id >= 1, epoch ms timestamp): a decoder that
 * parsed H.264 from offset 0 would find no start code and drop every frame.
 * Returns the unit length after the header. */
static size_t load_frame(uint8_t *frame, uint32_t index, uint32_t frame_id,
                         uint64_t ts_ms, bool *key)
{
    size_t i = index % MOCK_CLIP_FRAMES;
    size_t begin = mock_clip_au_start[i];
    size_t len = (size_t)mock_clip_au_start[i + 1u] - begin;
    assert((MEDIA_HEADER_SIZE + len) <= FRAME_SCRATCH);
    *key = (i % MOCK_CLIP_GOP) == 0u;
    write_media_header(frame, frame_id, (uint16_t)(*key ? 0x00u : 0x01u),
                       MOCK_CLIP_FPS, ts_ms);
    memcpy(frame + MEDIA_HEADER_SIZE, mock_clip + begin, len);
    if ((mode == MODE_HEAVY) && (len + 8u < HEAVY_AU_BYTES)) {
        /* Standard H.264 Filler Data NAL (type 12): ignored by decoders,
         * validated as Annex-B, and raises bitrate to ~1.3 MiB/s so slow
         * TCP clients hit backpressure reliably on loopback. */
        uint8_t *p = frame + MEDIA_HEADER_SIZE + len;
        size_t pad = HEAVY_AU_BYTES - len;
        p[0] = 0x00u;
        p[1] = 0x00u;
        p[2] = 0x00u;
        p[3] = 0x01u;
        p[4] = 0x0cu;
        memset(p + 5, 0xff, pad - 6u);
        p[pad - 1u] = 0x80u;
        len = HEAVY_AU_BYTES;
    }
    return len;
}

/* Sends one complete single-fragment frame on the given outer type/channel. */
static int send_single_fragment(int fd, uint8_t type, uint8_t channel,
                                const uint8_t *frame, size_t len)
{
    uint8_t hdr[FRAGMENT_HEADER_SIZE];
    hdr[0] = 0x7fu;
    hdr[1] = type;
    hdr[2] = channel;
    wr_le16(hdr + 3, 1u);
    wr_le16(hdr + 5, 0u);
    wr_le16(hdr + 7, (uint16_t)len);
    hdr[9] = 0u;
    hdr[10] = 0u;
    hdr[11] = 0u;
    if ((write_all(fd, hdr, sizeof(hdr)) != 0) ||
        (write_all(fd, frame, len) != 0)) {
        return -1;
    }
    return 0;
}

/* Sends one 60 ms audio frame according to audio_mode (docs/PROTOCOL.md 8). */
static int send_audio_frame(int fd, const uint8_t key[V380_CRYPTO_MEDIA_KEY_LEN],
                            uint32_t frame_id, uint64_t ts_ms,
                            uint32_t audio_index)
{
    /* One period of a 400 Hz sine wave at 8 kHz (20 samples = exact cycle). */
    static const int16_t tone20[20] = {
        0,      3708,   7053,   9708,   11413,  12000,  11413,
        9708,   7053,   3708,   0,      -3708,  -7053,  -9708,
        -11413, -12000, -11413, -9708,  -7053,  -3708,
    };
    uint8_t plain[AUDIO_PAYLOAD_BYTES];
    uint8_t enc[AUDIO_PAYLOAD_BYTES];
    uint8_t frame[AUDIO_LEGACY_HEADER_SIZE + AUDIO_PAYLOAD_BYTES];

    if (audio_mode == AUDIO_NONE) {
        return 0;
    }
    if ((audio_mode == AUDIO_STOP) && (audio_index >= AUDIO_STOP_FRAMES)) {
        return 0;
    }
    if (audio_mode == AUDIO_MALFORMED) {
        /* 16-byte header + 100 bytes (< 176 minimum): must be dropped cleanly. */
        write_media_header(frame, frame_id, 0x1au, 16u, ts_ms);
        memset(frame + MEDIA_HEADER_SIZE, 0x55, 100u);
        return send_single_fragment(fd, 0x1au, 2u, frame,
                                    MEDIA_HEADER_SIZE + 100u);
    }
    if (audio_mode == AUDIO_SILENCE) {
        memset(plain, 0x55, sizeof(plain));
    } else {
        for (size_t i = 0; i < sizeof(plain); i++) {
            plain[i] = alaw_encode(tone20[i % 20u]);
        }
    }
    if (mode == MODE_V30) {
        memcpy(enc, plain, sizeof(plain)); /* legacy plaintext firmware */
    } else if (v380_crypto_aes128_ecb_encrypt(key, plain, sizeof(plain), enc) !=
               V380_CRYPTO_OK) {
        return -1;
    }
    if (audio_mode == AUDIO_LEGACY) {
        /* Legacy type-0x16 variant with a 20-byte header. */
        memset(frame, 0, AUDIO_LEGACY_HEADER_SIZE);
        write_media_header(frame, frame_id, 0x16u, 16u, ts_ms);
        memcpy(frame + AUDIO_LEGACY_HEADER_SIZE, enc, sizeof(enc));
        return send_single_fragment(fd, 0x16u, 2u, frame,
                                    AUDIO_LEGACY_HEADER_SIZE + sizeof(enc));
    }
    write_media_header(frame, frame_id, 0x1au, 16u, ts_ms);
    memcpy(frame + MEDIA_HEADER_SIZE, enc, sizeof(enc));
    return send_single_fragment(fd, 0x1au, 2u, frame,
                                MEDIA_HEADER_SIZE + sizeof(enc));
}

/* Encrypts 64 of every 80 payload bytes (PROTOCOL.md section 7), including a
 * trailing 64-byte block when 64..79 bytes remain. */
static int encrypt_frame_payload(uint8_t *payload, size_t len,
                                 const uint8_t key[V380_CRYPTO_MEDIA_KEY_LEN])
{
    uint8_t enc[V380_CRYPTO_MEDIA_BLOCK];
    for (size_t off = 0; (off + V380_CRYPTO_MEDIA_BLOCK) <= len;
         off += V380_CRYPTO_MEDIA_STRIDE) {
        if (v380_crypto_aes128_ecb_encrypt(key, payload + off,
                                           V380_CRYPTO_MEDIA_BLOCK, enc) !=
            V380_CRYPTO_OK) {
            return -1;
        }
        memcpy(payload + off, enc, sizeof(enc));
    }
    return 0;
}

/* Splits one frame into ordered 12-byte-header fragments. */
static int send_fragmented(int fd, uint8_t type, const uint8_t *frame,
                           size_t len)
{
    size_t frag =
        (len > 4096u) ? FRAGMENT_PAYLOAD_LARGE : FRAGMENT_PAYLOAD_SMALL;
    size_t total = (len + frag - 1u) / frag;
    if ((total == 0u) || (total > 4096u)) {
        return -1;
    }
    for (size_t i = 0; i < total; i++) {
        size_t off = i * frag;
        size_t n = len - off;
        if (n > frag) {
            n = frag;
        }
        uint8_t hdr[FRAGMENT_HEADER_SIZE];
        hdr[0] = 0x7fu;
        hdr[1] = type;
        hdr[2] = 1u; /* channel 1 = video (docs/PROTOCOL.md section 7.1) */
        wr_le16(hdr + 3, (uint16_t)total);
        wr_le16(hdr + 5, (uint16_t)i);
        wr_le16(hdr + 7, (uint16_t)n);
        hdr[9] = 0u;
        hdr[10] = 0u;
        hdr[11] = 0u;
        if ((write_all(fd, hdr, sizeof(hdr)) != 0) ||
            (write_all(fd, frame + off, n) != 0)) {
            return -1;
        }
    }
    return 0;
}

/* Synthetic H.265 parameter-set access unit: VPS, SPS, PPS. The NAL
 * headers use nal_unit_type 32..34 with layer id 0 and temporal_id_plus1
 * 1; the payload bytes are arbitrary. */
static const uint8_t h265_au[] = {
    0x00, 0x00, 0x01, 0x40, 0x01, 0xaa, 0xbb, 0x00, 0x00, 0x01, 0x42,
    0x01, 0xcc, 0xdd, 0x00, 0x00, 0x01, 0x44, 0x01, 0xee, 0xff,
};

/* Sends the synthetic H.265 unit behind the media header, encrypted the
 * same way as the H.264 frames. */
static int send_h265_frame(int fd, const uint8_t key[V380_CRYPTO_MEDIA_KEY_LEN])
{
    uint8_t frame[MEDIA_HEADER_SIZE + sizeof(h265_au)];
    for (size_t k = 0; k < MEDIA_HEADER_SIZE; k++) {
        frame[k] = (uint8_t)(0x11u + k);
    }
    memcpy(frame + MEDIA_HEADER_SIZE, h265_au, sizeof(h265_au));
    if (encrypt_frame_payload(frame + MEDIA_HEADER_SIZE, sizeof(h265_au),
                              key) != 0) {
        return -1;
    }
    return send_fragmented(fd, 0x00u, frame,
                           MEDIA_HEADER_SIZE + sizeof(h265_au));
}

/* Drains the 16-byte frames sent on the live media stream: PTZ commands
 * (PROTOCOL.md §9) print as "ptz <cmd>" and the sound/audio-enable command
 * (§6) as "audio_cmd on|off"; anything else prints "badptz". */
static void drain_ptz(int fd, uint8_t buf[16], size_t *have)
{
    static const uint8_t cmds[5][16] = {
        {0xaa, 0x00, 0x00, 0x00, 0xe8, 0x03, 0xe8, 0x03,
         0xe8, 0x03, 0xe8, 0x03, 0x00, 0x00, 0x00, 0x00},
        {0xaa, 0x00, 0x00, 0x00, 0xe8, 0x03, 0xe8, 0x03,
         0xea, 0x03, 0xe8, 0x03, 0x00, 0x00, 0x00, 0x00},
        {0xaa, 0x00, 0x00, 0x00, 0xe8, 0x03, 0xe8, 0x03,
         0xe9, 0x03, 0xe8, 0x03, 0x00, 0x00, 0x00, 0x00},
        {0xaa, 0x00, 0x00, 0x00, 0xe8, 0x03, 0xe8, 0x03,
         0xe8, 0x03, 0xeb, 0x03, 0x00, 0x00, 0x00, 0x00},
        {0xaa, 0x00, 0x00, 0x00, 0xe8, 0x03, 0xe8, 0x03,
         0xe8, 0x03, 0xec, 0x03, 0x00, 0x00, 0x00, 0x00},
    };
    static const char *const names[5] = {"stop", "right", "left", "up", "down"};
    /* Sound/audio-enable command (PROTOCOL.md §6): off, then on. */
    static const uint8_t audio[2][16] = {
        {0x01, 0x21, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
         0x00, 0x10, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00},
        {0x01, 0x21, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
         0x01, 0x10, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00},
    };
    for (int step = 0; step < 16; step++) {
        ssize_t n = recv(fd, buf + *have, 16u - *have, MSG_DONTWAIT);
        if (n <= 0) {
            return;
        }
        *have += (size_t)n;
        if (*have < 16u) {
            return;
        }
        *have = 0u;
        const char *kind = "ptz";
        const char *matched = NULL;
        for (int k = 0; k < 5; k++) {
            if (memcmp(buf, cmds[k], 16u) == 0) {
                matched = names[k];
                break;
            }
        }
        if (matched == NULL) {
            kind = "audio_cmd";
            if (memcmp(buf, audio[0], 16u) == 0) {
                matched = "off";
            } else if (memcmp(buf, audio[1], 16u) == 0) {
                matched = "on";
            }
        }
        if (matched != NULL) {
            printf("%s %s\n", kind, matched);
        } else {
            printf("badptz\n");
        }
        fflush(stdout);
    }
}

/* Media phase: cmd 303 arrived after resp401; validate the token and send
 * synthetic encrypted frames. */
static void serve_stream(int fd, uint32_t quality)
{
    uint8_t req[LOGIN_REQ_SIZE];
    uint8_t key[V380_CRYPTO_MEDIA_KEY_LEN];
    if (read_exact(fd, req, sizeof(req)) != 0) {
        return;
    }
    if ((rd_le32(req + 0) != 303u) ||
        (rd_le32(req + 4) != MEDIA_START_TOKEN)) {
        printf("bad303\n");
        fflush(stdout);
        return;
    }
    printf("media_done quality=%u\n", (unsigned)quality);
    fflush(stdout);
    assert(v380_crypto_media_key(MOCK_TICKET, key) == V380_CRYPTO_OK);
    if (mode == MODE_BAD_FRAME) {
        /* 0x1f/0x6f control bytes followed by a stray 0x7f with total=0 only
         * 5 bytes before the real frames, plus a 0x5b control frame. */
        static const uint8_t bad[] = {
            0x1fu, 0x6fu, 0x7fu, 0x00u, 0x00u, 0x00u, 0x00u,
        };
        if (write_all(fd, bad, sizeof(bad)) != 0) {
            return;
        }
        static const uint8_t ctrl[8] = { 1, 2, 3, 4, 5, 6, 7, 8 };
        if (send_single_fragment(fd, 0x5bu, 0u, ctrl, sizeof(ctrl)) != 0) {
            return;
        }
    }
    if (mode == MODE_H265) {
        if (send_h265_frame(fd, key) != 0) {
            return;
        }
        printf("frames_done quality=%u\n", (unsigned)quality);
        fflush(stdout);
        sleep_ms(500);
        return;
    }
    uint8_t *frame = malloc(FRAME_SCRATCH);
    assert(frame != NULL);
    uint32_t frame_id = (mode == MODE_EARLY_MEDIA) ? 2u : 1u;
    if ((mode == MODE_STREAM) || (mode == MODE_HEAVY)) {
        /* Real-time 10 ms tick loop: video every 5th tick (50 ms = 20 fps),
         * audio every 6th tick (60 ms = 480 A-law samples at 8 kHz).
         * stream_frames == 0 streams indefinitely until peer close or SIGTERM. */
        uint64_t start_ms = monotonic_ms();
        uint32_t video_sent = 0u;
        uint32_t audio_sent = 0u;
        uint8_t ptz_buf[16];
        size_t ptz_have = 0u;
        bool infinite = (stream_frames == 0);
        uint64_t total_ticks = (uint64_t)stream_frames * 5u;
        for (uint64_t tick = 0u;
             (g_stop == 0) && (infinite || (tick < total_ticks)); tick++) {
            drain_ptz(fd, ptz_buf, &ptz_have);
            uint64_t tick_ms = tick * 10u;
            if ((tick % 5u) == 0u) {
                bool is_key = false;
                size_t au = load_frame(frame, video_sent, frame_id++,
                                       MOCK_EPOCH_MS + tick_ms, &is_key);
                if (encrypt_frame_payload(frame + MEDIA_HEADER_SIZE, au, key) !=
                    0) {
                    free(frame);
                    return;
                }
                uint8_t type = is_key ? (uint8_t)0x00u : (uint8_t)0x01u;
                if (send_fragmented(fd, type, frame, MEDIA_HEADER_SIZE + au) !=
                    0) {
                    free(frame);
                    return;
                }
                video_sent++;
            }
            if ((tick % 6u) == 0u) {
                if (send_audio_frame(fd, key, frame_id++,
                                     MOCK_EPOCH_MS + tick_ms + 25u,
                                     audio_sent) != 0) {
                    free(frame);
                    return;
                }
                audio_sent++;
            }
            uint64_t target = start_ms + ((tick + 1u) * 10u);
            uint64_t now = monotonic_ms();
            if (target > now) {
                sleep_ms((int)(target - now));
            }
        }
    } else {
        int start_idx = (mode == MODE_EARLY_MEDIA) ? 1 : 0;
        for (int i = start_idx; (g_stop == 0) && (i < FRAMES_SENT); i++) {
            bool is_key = false;
            size_t au = load_frame(frame, (uint32_t)i, frame_id++,
                                   MOCK_EPOCH_MS + ((uint64_t)i * 100u),
                                   &is_key);
            if ((mode != MODE_V30) &&
                (encrypt_frame_payload(frame + MEDIA_HEADER_SIZE, au, key) !=
                 0)) {
                free(frame);
                return;
            }
            uint8_t type = is_key ? (uint8_t)0x00u : (uint8_t)0x01u;
            if (send_fragmented(fd, type, frame, MEDIA_HEADER_SIZE + au) != 0) {
                free(frame);
                return;
            }
            if (mode == MODE_V30) {
                if (send_audio_frame(fd, key, frame_id++,
                                     MOCK_EPOCH_MS + ((uint64_t)i * 100u) + 25u,
                                     (uint32_t)i) != 0) {
                    free(frame);
                    return;
                }
            }
            sleep_ms(100);
        }
    }
    free(frame);
    if (g_stop != 0) {
        return;
    }
    printf("frames_done quality=%u\n", (unsigned)quality);
    fflush(stdout);
    /* Keep the media connection open briefly, then close: the service
     * sees an orderly shutdown and reconnects through its backoff. */
    sleep_ms(500);
}

/* Media phase: the 256-byte cmd 301 arrived; validate and answer 401
 * (with the optional ack), then expect cmd 303. */
static void handle_media(int fd, const uint8_t *cmd)
{
    uint8_t req[LOGIN_REQ_SIZE - 4];
    uint8_t ack[6] = { 0 };
    uint8_t resp[MEDIA_RESP_SIZE];
    if (read_exact(fd, req, sizeof(req)) != 0) {
        return;
    }
    assert(rd_le32(cmd) == 301u);
    /* req is the request after the leading command: the ticket sits at
     * absolute offset 14 (req + 10), selector at 22 (req + 18), quality at
     * absolute 26 (req + 22). */
    if (rd_le32(req + 10) != MOCK_TICKET) {
        printf("badticket\n");
        fflush(stdout);
        return;
    }
    if (rd_le32(req + 18) != MEDIA_AUDIO_SELECTOR) {
        printf("badselector\n");
        fflush(stdout);
        return;
    }
    uint32_t quality = rd_le32(req + 22);
    if (quality > 1u) {
        printf("badquality\n");
        fflush(stdout);
        return;
    }
    if (media_delay_ms > 0) {
        sleep_ms(media_delay_ms);
    }
    if (mode == MODE_CLOSE) {
        return;
    }
    if (mode == MODE_ACK) {
        (void)write_all(fd, ack, sizeof(ack));
    }
    uint32_t result = (mode == MODE_BAD_MEDIA) ? 1002u : 1001u;
    build_media_response(resp, result, quality);
    size_t n = (mode == MODE_TRUNCATE) ? MEDIA_RESP_SIZE / 2
                                       : MEDIA_RESP_SIZE;
    if (write_all(fd, resp, n) != 0) {
        return;
    }
    if (mode == MODE_TRUNCATE) {
        return;
    }
    if (result != 1001u) {
        return; /* the service must not send 303 on a failure result */
    }
    if (mode == MODE_EARLY_MEDIA) {
        /* docs/PROTOCOL.md section 6: camera may start sending control/media
         * bytes immediately after resp401, before cmd 303 arrives. */
        static const uint8_t ctrl[8] = { 0x10, 0x20, 0x30, 0x40,
                                         0x50, 0x60, 0x70, 0x80 };
        uint8_t key[V380_CRYPTO_MEDIA_KEY_LEN];
        uint8_t *frame = malloc(FRAME_SCRATCH);
        assert(frame != NULL);
        bool is_key = false;
        assert(v380_crypto_media_key(MOCK_TICKET, key) == V380_CRYPTO_OK);
        if (send_single_fragment(fd, 0x5bu, 0u, ctrl, sizeof(ctrl)) != 0) {
            free(frame);
            return;
        }
        size_t au = load_frame(frame, 0u, 1u, MOCK_EPOCH_MS, &is_key);
        if (encrypt_frame_payload(frame + MEDIA_HEADER_SIZE, au, key) != 0) {
            free(frame);
            return;
        }
        int sret = send_fragmented(fd, is_key ? (uint8_t)0x00u : (uint8_t)0x01u,
                                   frame, MEDIA_HEADER_SIZE + au);
        free(frame);
        if (sret != 0) {
            return;
        }
    }
    serve_stream(fd, quality);
}

typedef struct {
    pthread_t thread;
    int fd;
    uint32_t auth_result;
    bool spawned;
    bool done;
} mock_worker;

static pthread_mutex_t g_workers_mu = PTHREAD_MUTEX_INITIALIZER;
static mock_worker g_workers[MAX_WORKERS];

static void *worker_main(void *arg)
{
    mock_worker *w = (mock_worker *)arg;
    int fd = w->fd;
    uint32_t result = w->auth_result;
    struct timeval tv = { .tv_sec = RECV_TIMEOUT_SEC, .tv_usec = 0 };
    (void)setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    uint8_t cmd[4];
    if (read_exact(fd, cmd, sizeof(cmd)) == 0) {
        switch (rd_le32(cmd)) {
        case 1167u:
            handle_auth(fd, result, cmd);
            break;
        case 377u:
            handle_prelogin(fd, cmd);
            break;
        case 301u:
            handle_media(fd, cmd);
            break;
        default:
            printf("badcmd %u\n", (unsigned)rd_le32(cmd));
            fflush(stdout);
            break;
        }
    }
    pthread_mutex_lock(&g_workers_mu);
    w->fd = -1;
    w->done = true;
    pthread_mutex_unlock(&g_workers_mu);
    close(fd);
    return NULL;
}

static void reap_workers(void)
{
    for (int i = 0; i < MAX_WORKERS; i++) {
        bool ready = false;
        pthread_mutex_lock(&g_workers_mu);
        if (g_workers[i].spawned && g_workers[i].done) {
            ready = true;
        }
        pthread_mutex_unlock(&g_workers_mu);
        if (ready) {
            (void)pthread_join(g_workers[i].thread, NULL);
            pthread_mutex_lock(&g_workers_mu);
            g_workers[i].spawned = false;
            g_workers[i].done = false;
            g_workers[i].fd = -1;
            pthread_mutex_unlock(&g_workers_mu);
        }
    }
}

static void stop_all_workers(void)
{
    pthread_mutex_lock(&g_workers_mu);
    for (int i = 0; i < MAX_WORKERS; i++) {
        if (g_workers[i].spawned && (g_workers[i].fd >= 0)) {
            (void)shutdown(g_workers[i].fd, SHUT_RDWR);
        }
    }
    pthread_mutex_unlock(&g_workers_mu);
    for (int i = 0; i < MAX_WORKERS; i++) {
        if (g_workers[i].spawned) {
            (void)pthread_join(g_workers[i].thread, NULL);
            g_workers[i].spawned = false;
            g_workers[i].done = false;
            g_workers[i].fd = -1;
        }
    }
}

int main(int argc, char **argv)
{
    signal(SIGPIPE, SIG_IGN);
    struct sigaction sa_stop;
    memset(&sa_stop, 0, sizeof(sa_stop));
    sa_stop.sa_handler = on_signal;
    sigemptyset(&sa_stop.sa_mask);
    (void)sigaction(SIGTERM, &sa_stop, NULL);
    (void)sigaction(SIGINT, &sa_stop, NULL);

    if ((argc < 3) || (argc > 5)) {
        fprintf(stderr,
                "usage: mock_camera <port> <auth-result> [normal|ack|close|"
                "truncate|early|noprelogin|badprelogin|ctrlclose|badmedia|badframe|"
                "h265|earlymedia|v30|delay:<ms>|mediadelay:<ms>|"
                "stream[:<frames>]|heavy[:<frames>]] "
                "[tone|silence|malformed|legacy|stop|none]\n");
        return 2;
    }
    int port = atoi(argv[1]);
    assert(port >= 0 && port <= 65535);
    uint32_t result = (uint32_t)strtoul(argv[2], NULL, 10);
    mock_password = getenv("MOCK_PASSWORD");
    const char *noptz = getenv("MOCK_NO_PTZ");
    mock_no_ptz = (noptz != NULL) && (strcmp(noptz, "1") == 0);
    if (argc >= 4) {
        const char *m = argv[3];
        if (strcmp(m, "ack") == 0) {
            mode = MODE_ACK;
        } else if (strcmp(m, "close") == 0) {
            mode = MODE_CLOSE;
        } else if (strcmp(m, "truncate") == 0) {
            mode = MODE_TRUNCATE;
        } else if (strcmp(m, "early") == 0) {
            mode = MODE_EARLY_CLOSE;
        } else if (strcmp(m, "noprelogin") == 0) {
            mode = MODE_NOPRELOGIN;
        } else if (strcmp(m, "badprelogin") == 0) {
            mode = MODE_BAD_PRELOGIN;
        } else if (strcmp(m, "ctrlclose") == 0) {
            mode = MODE_CTRL_CLOSE;
        } else if (strcmp(m, "badmedia") == 0) {
            mode = MODE_BAD_MEDIA;
        } else if (strcmp(m, "badframe") == 0) {
            mode = MODE_BAD_FRAME;
        } else if (strcmp(m, "h265") == 0) {
            mode = MODE_H265;
        } else if (strcmp(m, "earlymedia") == 0) {
            mode = MODE_EARLY_MEDIA;
        } else if (strcmp(m, "v30") == 0) {
            mode = MODE_V30;
        } else if (strcmp(m, "stream") == 0) {
            mode = MODE_STREAM;
        } else if (strncmp(m, "stream:", 7) == 0) {
            mode = MODE_STREAM;
            stream_frames = atoi(m + 7);
            assert(stream_frames >= 0 && stream_frames <= STREAM_MAX_FRAMES);
        } else if (strcmp(m, "heavy") == 0) {
            mode = MODE_HEAVY;
        } else if (strncmp(m, "heavy:", 6) == 0) {
            mode = MODE_HEAVY;
            stream_frames = atoi(m + 6);
            assert(stream_frames >= 0 && stream_frames <= STREAM_MAX_FRAMES);
        } else if (strncmp(m, "delay:", 6) == 0) {
            extra_delay_ms = atoi(m + 6);
            assert(extra_delay_ms >= 0 && extra_delay_ms <= 30000);
        } else if (strncmp(m, "mediadelay:", 11) == 0) {
            media_delay_ms = atoi(m + 11);
            assert(media_delay_ms >= 0 && media_delay_ms <= 30000);
        } else if (strcmp(m, "normal") != 0) {
            fprintf(stderr, "unknown mode: %s\n", m);
            return 2;
        }
    }
    if (argc == 5) {
        const char *a = argv[4];
        if (strcmp(a, "tone") == 0) {
            audio_mode = AUDIO_TONE;
        } else if (strcmp(a, "silence") == 0) {
            audio_mode = AUDIO_SILENCE;
        } else if (strcmp(a, "malformed") == 0) {
            audio_mode = AUDIO_MALFORMED;
        } else if (strcmp(a, "legacy") == 0) {
            audio_mode = AUDIO_LEGACY;
        } else if (strcmp(a, "stop") == 0) {
            audio_mode = AUDIO_STOP;
        } else if (strcmp(a, "none") == 0) {
            audio_mode = AUDIO_NONE;
        } else {
            fprintf(stderr, "unknown audio mode: %s\n", a);
            return 2;
        }
    }

    for (int i = 0; i < MAX_WORKERS; i++) {
        g_workers[i].fd = -1;
    }

    int ls = socket(AF_INET, SOCK_STREAM, 0);
    assert(ls >= 0);
    int one = 1;
    assert(setsockopt(ls, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one)) == 0);
    struct sockaddr_in sa;
    memset(&sa, 0, sizeof(sa));
    sa.sin_family = AF_INET;
    sa.sin_port = htons((uint16_t)port);
    sa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    assert(bind(ls, (struct sockaddr *)&sa, sizeof(sa)) == 0);
    assert(listen(ls, 32) == 0);
    struct sockaddr_in bound;
    socklen_t blen = sizeof(bound);
    assert(getsockname(ls, (struct sockaddr *)&bound, &blen) == 0);
    printf("ready %u\n", (unsigned)ntohs(bound.sin_port));
    fflush(stdout);

    while (g_stop == 0) {
        int fd = accept(ls, NULL, NULL);
        if (fd < 0) {
            if (errno == EINTR) {
                continue;
            }
            break;
        }
        reap_workers();
        if (mode == MODE_EARLY_CLOSE) {
            close(fd);
            continue;
        }
        int slot = -1;
        for (int i = 0; i < MAX_WORKERS; i++) {
            if (!g_workers[i].spawned) {
                slot = i;
                break;
            }
        }
        if (slot < 0) {
            close(fd);
            continue;
        }
        g_workers[slot].fd = fd;
        g_workers[slot].auth_result = result;
        g_workers[slot].done = false;
        g_workers[slot].spawned = true;
        if (pthread_create(&g_workers[slot].thread, NULL, worker_main,
                           &g_workers[slot]) != 0) {
            g_workers[slot].spawned = false;
            g_workers[slot].fd = -1;
            close(fd);
        }
    }
    close(ls);
    stop_all_workers();
    return 0;
}
