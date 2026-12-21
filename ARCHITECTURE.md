# Architecture

Current design of V380 Restreamer (version 1.1.0). Wire protocol notes are in
`docs/PROTOCOL.md`; configuration and deployment are in `docs/CONFIGURATION.md`
and `docs/DEPLOYMENT.md`; architecture decisions are recorded in `docs/adr/`;
history and acceptance logs are in `CHANGELOG.md`; goals, roadmap, risks and
open questions are in `PLAN.md`.

## 3. Target platform and dependencies

| Item | Decision |
|---|---|
| Language | C23 (`-std=c23`), ISO C plus POSIX.1-2008 |
| OS | Linux (aarch64 and x86_64), kernel 5.10+ |
| Compilers | GCC >= 14 or Clang >= 18, `-Werror` in CI |
| libc | glibc (no version-specific C23 symbols; `<stdckdint.h>` is optional with a compiler-builtin fallback) |
| Build | Meson >= 1.6 + Ninja |
| Crypto | OpenSSL libcrypto >= 3.0 (`EVP_*`, `RAND_bytes`) |
| Event loop | Linux `epoll`, `signalfd`, timer min-heap, nonblocking sockets; single static dispatch and reviewed callback sink tables |
| Threads | Single reactor thread for v1; optional worker pool later |
| Media | Raw H.264 packetization and PCMA repacketization; no FFmpeg/GStreamer |
| XML/HTTP | Small in-tree tokenizer/HTTP/1.1 server for ONVIF; no libxml2 |
| Config | Strict INI subset parsed in-tree; no external parser |
| Tests | In-tree C test harness; mock camera; optional ffprobe/VLC externally |

Rationale: a single-threaded reactor removes lock complexity and is sufficient
for a handful of cameras and RTSP clients. AES-128-ECB over a few MB/s is cheap.
If profiling later shows a bottleneck, a worker pool can be added behind an
explicit queue without changing the protocol layer.

Dependency policy:

- libcrypto is used for AES and random bytes. Do not implement AES from scratch.
- No FFmpeg/libavcodec in v1. Audio is G.711 A-law (PCMA) repacketised from the
  camera's 60 ms frames into 20 ms RTP packets; video is passed through as H.264.
  No audio decoding or transcoding.
- No libevent/libuv; the epoll reactor is small and testable.
- No libxml2; ONVIF needs only a bounded subset and accepting arbitrary XML
  entities would be a security risk.
- No DNS resolution in the service; camera addresses are IPv4 literals.
  Listener `bind`/`http_bind` accept IPv4 or IPv6 literals (`::` dual-stack).

---


## 4. Repository layout

```
.
├── README.md                  quick overview and usage
├── ARCHITECTURE.md            this document: current design and coding rules
├── PLAN.md                    goals, non-goals, roadmap, risks, open questions
├── CHANGELOG.md               release history and acceptance logs
├── CONTRIBUTING.md            clean-room and contribution rules
├── SECURITY.md                threat model and reporting
├── docs/
│   ├── PROTOCOL.md
│   ├── CONFIGURATION.md
│   ├── DEPLOYMENT.md
│   └── adr/                   architecture decision records
├── include/v380/              public module interfaces
├── src/
│   ├── main.c, config.c, log.c, loop.c, service.c, net.c, notify.c, util.c
│   ├── camera.c               init, read-only views, event dispatch, shutdown
│   ├── camera_login.c         connect/login/control-channel state machine
│   ├── camera_media.c         streaming frame pipeline and media I/O
│   ├── camera_ptz.c           PTZ queueing, repeat timer and media writes
│   ├── camera_internal.h      shared internal camera declarations
│   ├── auth.c, prelogin.c, media_login.c, frame.c, audio.c, crypto.c,
│   │   ptz.c, digest.c, assert.c
│   ├── rtsp/
│   │   ├── rtsp.c             server API, request handling, listener
│   │   ├── rtsp_session.c     time, responses, sessions, timers
│   │   ├── rtsp_queue.c       chunk pool, media/audio/control queues
│   │   ├── rtsp_fanout.c      publish fan-out and RTP timeline
│   │   ├── rtsp_transport.c   UDP sockets and transport setup
│   │   ├── rtsp_internal.h    shared internal RTSP declarations
│   │   ├── rtsp_msg.c         RTSP parser and URL/Transport parsing
│   │   ├── rtp.c
│   │   └── sdp.c
│   └── http/
│       ├── http.c
│       ├── onvif.c
│       └── xml.c
├── tests/
│   ├── unit/
│   ├── cli/
│   ├── integration/           mock-camera scripts and rtsp_probe
│   ├── fuzz/                  libFuzzer harnesses and seed corpora
│   ├── mock/
│   └── rules/                 coding-rules gate, fixtures, exceptions.toml
├── packaging/
│   ├── systemd/v380-restreamer.service
│   ├── sysusers/v380-restreamer.conf
│   └── v380-restreamer.conf.example
└── man/v380-restreamer.1
```

---

## 5. Architecture

### 5.1 Process model

One process, one reactor thread, no blocking calls in the event loop:

```
                    ┌──────────────────────────────┐
                    │         epoll reactor        │
                    │  listeners / timers / signal │
                    └──────────────┬───────────────┘
                                   │
      ┌────────────────────────────┼────────────────────────────┐
      │                            │                            │
┌─────▼─────┐              ┌───────▼───────┐            ┌───────▼───────┐
│  Camera   │              │  Camera       │            │  RTSP/HTTP    │
│  stream A │              │  stream B     │            │  clients      │
│  state    │              │  state        │            │  state        │
└─────┬─────┘              └───────┬───────┘            └───────┬───────┘
      │                            │                            │
      └───────────────┬────────────┴────────────────────────────┘
                      │
              ┌───────▼────────┐
              │ frame bus      │
              │ per-client     │
              │ bounded queues │
              └────────────────┘
```

- `camera` is configuration plus per-camera state and PTZ queue.
- `camera_stream` is one TCP session/quality (SD or HD); parallel qualities are
  independent state machines.
- `frame_bus` (the service's camera output sink) hands each validated video
  access unit (and each audio frame) to the RTSP subscribers and keeps the
  SPS/PPS cache current. Every subscriber packetizes the unit into its own
  bounded send queue (section 10.4 and 5.3); frames are not shared by
  reference.
- RTSP, HTTP and ONVIF read cameras through narrow read-only views
  (`v380_camera_info`, `v380_stream_info` and `v380_camera_name`) instead of
  touching `v380_camera` fields directly; the camera module owns those
  structures.

### 5.2 Main modules

| Module | Responsibility |
|---|---|
| `config` | Parse/validate INI, secrets, limits; immutable after startup |
| `log` | Structured key=value logging, levels, rate limiting, no secrets |
| `loop` | epoll registration, timer heap, signalfd, clean stop or non-zero abort; no callbacks |
| `service` | Single static dispatch entry called by `loop`; bounded event routing to subsystem handlers |
| `net` | Nonblocking connect/accept, exact read/write helpers, address formatting |
| `camera` | Init, read-only views, event/timer dispatch, shutdown; split into `camera_login` (connect/login/control channel), `camera_media` (streaming frame pipeline and media I/O) and `camera_ptz` (PTZ queue, repeat timer, media writes) |
| `auth` | Cmd 1167/1168 build/parse, password envelope, capability decode |
| `prelogin` | Cmd 377/477 separate connection |
| `media_login` | Cmd 301/401, optional 6-byte ack, media key selection |
| `frame` | 12-byte fragment parser, assembly, validation, 16-byte media header, audio/video type dispatch, byte-wise resync |
| `audio` | Type-`0x1a` parsing, contiguous AES-128-ECB, A-law validation, 20 ms repacketization, timestamp mapping |
| `crypto` | AES-128-ECB via libcrypto, key derivation/zeroization, random keys |
| `rtsp` | RTSP/1.0 server and session table (`rtsp.c`), responses/timers/session lifecycle (`rtsp_session.c`), send queues and chunk pool (`rtsp_queue.c`), publish fan-out and RTP timeline (`rtsp_fanout.c`), UDP/transport setup (`rtsp_transport.c`); `rtsp_msg.c` holds the text parsers |
| `rtp` | H.264 FU-A/STAP-A packetization, PCMA 20 ms packetization, per-track sequence/SSRC, pacing |
| `sdp` | Dynamic SDP, SPS/PPS cache, profile-level-id, PCMA audio track |
| `http` | HTTP/1.1 listener, health/metrics, ONVIF transport |
| `onvif` | SOAP dispatch, device/media/PTZ services |
| `xml` | Bounded XML tokenizer, no DTD/entities, depth limit |
| `util` | Checked length arithmetic (`util.h`, the single reviewed conditional), base64; endian helpers live in `endian.h`, random in `crypto`, assertions in `assert.h` |

### 5.3 Concurrency and ownership

- All state is owned by the reactor thread. No locks in v1.
- Camera sockets and RTSP/HTTP clients are nonblocking; every read/write path
  is a state machine.
- Frames are handed to the RTSP server through the camera sink callback
  table supplied by the service (`v380_camera_sink`), and RTSP demand/touch
  and ONVIF PTZ calls reach the camera through `v380_rtsp_sink` and
  `v380_onvif_ptz_sink`. These three small callback tables are the reviewed
  callback-table exception (listed in `tests/rules/exceptions.toml`); modules do not
  include the service header or call a service global. Unit tests and fuzz
  harnesses provide their own no-op or recording sinks, so the service has no
  test-only `started` branches. There is no worker pool in v1.
- No dynamic memory allocation after startup initialization (rule 3, §16.1):
  the camera assembly buffers, the RTSP client table, and the RTSP media
  chunk pool are fixed-capacity structures sized from the §13.3 limits at
  init; exhaustion drops data or refuses new work and never allocates.
- Each RTSP client owns a bounded media queue (a ring
  of 64 KiB chunks taken from a shared pool, capped at 9 MiB per client,
  enough for the RTP form of a maximum 8 MiB frame) and a small control
  queue for responses. The camera's frame buffer is only valid until its
  next frame, and holding shared, reference-counted frames for up to two
  seconds per client (§10.4) would need a frame pool with per-client
  cursors; copying packetized bytes into per-client queues is simpler,
  isolates slow clients completely, and costs one memcpy per client. One
  pool serves all clients so the 9 MiB per-client ceiling costs 64 MiB
  once instead of 576 MiB for 64 client slots.
- Dispatch uses no function pointers outside the reviewed sink tables (rule 9,
  §16.1): watchers are registered as `(kind, slot)` pairs; on readiness, timer
  expiry, or signal the loop makes exactly one static call
  `v380_service_dispatch(kind, id, events)`, which routes events via a bounded
  `switch` over a closed enum.
- Module headers are acyclic: `camera`, `rtsp`, `http` and `onvif` depend only
  on their own headers and small sink/read-only view types; `service` wires the
  sinks and is the single composition root.
- A slow RTSP client must never stall a camera. Its queue is bounded; P-frames
  may be dropped, keyframes are retained, and a permanently slow client is
  disconnected.

---


## 6. State machines

### 6.1 Camera stream

```
IDLE
  └─(client/always)─> CONNECTING
CONNECTING ──timeout/error──> BACKOFF
CONNECTING ──connected──> AUTH_TX
AUTH_TX ──send 1167──> AUTH_RX
AUTH_RX ──resp 1168/1001──> PRELOGIN_CONNECT
AUTH_RX ──1011/1012/1018──> AUTH_REJECTED (long backoff, log actionable error)
PRELOGIN_CONNECT ──connected──> PRELOGIN_TX
PRELOGIN_TX ──377──> PRELOGIN_RX
PRELOGIN_RX ──477/1001──> MEDIA_CONNECT
MEDIA_CONNECT ──connected──> MEDIA_TX
MEDIA_TX ──301──> MEDIA_RX
MEDIA_RX ──ack? + 401/1001──> STREAM_TX
STREAM_TX ──303──> STREAMING
STREAMING ──EOF/error/idle──> BACKOFF
BACKOFF ──timer──> CONNECTING (if still needed)
```

Rules:

- Each quality has its own TCP connection and auth ticket; do not assume the
  camera shares one media session across qualities.
- The 377/477 prelogin is a separate connection kept open as the control
  channel (16-byte `0xbc` heartbeat every ~3 s; section 4 of PROTOCOL.md);
  the media login uses yet another new connection.
- The optional 6-byte zero ack is consumed before resp401; resp401 is exactly
  32 bytes, and a larger read swallows the start of the media stream.
- No "go" wait on LAN; send 303 immediately after resp401. The camera may start
  sending frames before 303 arrives; there is no 303 ack, so resync over any
  short control packet.
- Send cmd 301 offset 22 as `0x1000` for app parity. It does **not** gate audio
  on the tested firmware: `0`, `0x1000`, and `0x1001` all produced 165 audio
  frames per 10 s on 2026-12-11. Video-only mode must drop type-`0x1a` frames
  locally; the camera cannot be asked to stop them.
- The app also sends a 16-byte `0x21` sound/audio-enable command after 303
  (`0x1000` off, `0x1001` on). The service sends it 300 ms after cmd 303 for
  parity: `0x1001` for `audio = on`, `0x1000` for `audio = off`. The camera
  streams without it and audio frames are sent either way.
- Every media frame carries a 16-byte plaintext header with a global frame ID,
  media type, rate hint, and a shared 64-bit Unix-epoch-millisecond timestamp.
  Audio and video timestamps are only a few milliseconds apart; keep that
  relationship for A/V sync.
- Auth rejection (`1011`, `1012`, `1018`) backs off for minutes and logs a
  non-retryable classification; network failures use exponential backoff
  (1 s, 2 s, 4 s ... cap 30 s, +/- 20% jitter). The network failure counter
  resets only when a stream reaches STREAMING: a camera that authenticates
  but fails prelogin or media login still backs off exponentially instead of
  being retried in a tight loop.
- The cmd 1168 session value is stored and zeroized but not read in v1; it is
  reserved for later PTZ/ONVIF uplink stages.
- A stream with no subscribers stops and returns to `IDLE` in `on_demand`
  mode (default) after a 5 s linger grace period covering the
  `DESCRIBE -> SETUP` transition and quick player reconnects; `always`
  connects every configured stream at startup and keeps it running for NVRs.
- PTZ requires an active stream; if none, ONVIF returns a clear 503/SOAP fault.

### 6.2 RTSP client

```
NEW ─> OPTIONS/DESCRIBE ─> SETUP ─> READY ─> PLAY ─> STREAMING ─> TEARDOWN/EOF
                                                             │
                                                             └─(holds until the next keyframe)─>┘
```

- One TCP connection carries one session with up to two tracks (`trackID=0`
  video and, when offered, `trackID=1` audio).
- A client is bound to one camera stream at SETUP; the track must be
  `trackID=0` or (when the stream offers audio) `trackID=1` and the camera
  quality must be configured, else 404.
- On PLAY, the video track waits for the next keyframe: non-keyframes are not
  sent (and not counted as drops) until one arrives. A keyframe that
  carries no SPS/PPS is preceded by the cached parameter sets. Audio starts at
  the next audio frame and has no keyframe gate. A client that requests only
  video does not receive audio.
- If the camera stream goes down, the clients bound to it keep their RTSP
  sessions but their video track is unkeyed again and their queued media is
  dropped; the next keyframe of the reconnected camera session resumes them.
- Each set-up track keeps its own sequence number, SSRC, last timestamp, and
  sender-report counters. Audio and video timestamps share one timeline, the
  camera's capture clock on the service clock (section 11.4), so A/V sync is
  the camera's own.
- A session is identified by a random 16-character id (`Session:
  <id>;timeout=60`); a request that names another session gets 454.
- Per session: transport, per-track RTP sequence (random start), SSRC (random),
  last access-unit timestamp, last activity, and last sender report.
- `RTP-Info` in the PLAY answer names the client's next sequence number
  and the RTP timestamp of the latest access unit published for the
  stream.
- `GET_PARAMETER` and `SET_PARAMETER` are accepted as keepalives in every
  state.
- Liveness: a session that has not reached PLAY is closed 10 s after
  accept, regardless of keepalives; a playing session is closed after 60 s
  without an RTSP request or RTCP packet from the client (interleaved or
  UDP). A streaming client is sent an RTCP sender report every 5 s. Each
  client owns one loop timer that is armed for the earliest of: the
  DESCRIBE wait, the next sender report, the setup timeout, and the session
  timeout.
- A client that stops reading is handled by backpressure (section 10.4).
- `TEARDOWN` drops the client's queued media, answers 200 best effort (a
  client that closed right after sending it is already gone), and ends
  the connection.

### 6.3 Shutdown and reload

- SIGTERM/SIGINT via signalfd: stop accepting, close camera sockets, flush
  RTSP BYE/TEARDOWN best-effort, zero keys, close fds, exit 0 within 5 s.
- SIGHUP parses and validates the configuration into a spare buffer first; a
  rejected configuration is logged as `reload_failed` and the running service
  is left untouched. A valid configuration replaces the service in place:
  listeners and camera sessions restart with the new configuration (RTSP
  clients see a short interruption), secrets are zeroized, and the log level
  is updated. A termination signal in the same signalfd burst wins over
  SIGHUP.
- The service sends systemd `READY=1` after the listeners are up, pings
  `WATCHDOG=1` at half of `WATCHDOG_USEC` on a loop timer, and sends
  `STOPPING=1` on final shutdown (a reload does not send it). This is one
  datagram to `$NOTIFY_SOCKET`; libsystemd is not linked.
- Systemd unit uses `Type=notify`, `WatchdogSec=30s`, `NotifyAccess=main`,
  `ExecReload=/bin/kill -HUP $MAINPID`, `TimeoutStopSec=10`,
  `KillSignal=SIGTERM`, and `RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX`.

---


## 7. Networking and event loop

- Listeners accept IPv4 or IPv6 literals: `bind` selects the RTSP address
  (default `127.0.0.1`) and `http_bind` optionally a separate HTTP/ONVIF
  address (default `bind`). An IPv6 listener sets `IPV6_V6ONLY=0` so `::`
  serves both families; IPv4-mapped peers normalize to IPv4 for SDP/ONVIF
  URLs, per-IP counters and UDP transport selection. Camera addresses remain
  IPv4 literals.
- `socket(family, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0)`.
  Accepted sockets are made nonblocking and close-on-exec with `accept()`
  plus `fcntl()`: `accept4()` is a GNU extension and would need
  `_GNU_SOURCE`, which the rule 8 feature-macro allowlist does not admit.
  At most 32 sessions per client IP (half the client table, allowing an
  NVR recording every camera of a 16-camera configuration), with at most
  8 non-PLAYING sessions per IP so idle connections from a few hosts cannot
  hold the whole table. The listen backlog is the client table (64), so
  such a burst of connections is queued rather than dropped into SYN
  retries.
- `TCP_NODELAY` on camera and RTSP sockets; `SO_KEEPALIVE` optional.
- Level-triggered epoll for clarity; `EPOLLRDHUP` handled.
- The epoll event cookie is the watcher slot index (an integer), never a pointer.
- Per-wake drain caps so no source starves the loop and every loop is
  statically bounded (rule 2, section 16.1): a camera or an RTSP client
  reads at most eight batches per dispatch, a client writes at most
  sixteen times (TCP) or sends 256 datagrams (UDP), and the listener
  accepts at most sixteen connections.
- Read/write helpers use deadlines and return `WOULD_BLOCK` rather than
  blocking; no `recv(..., MSG_WAITALL)`.
- Timers: fixed-capacity min-heap of `{deadline, kind, id, period}` with
  iterative (non-recursive) heap operations; `epoll_wait` timeout is the next
  deadline; no per-connection timerfd.
- `signalfd` for SIGTERM/SIGINT/SIGHUP; block signals in all threads.
- Random material (session ids, SSRCs, sequence numbers, password keys) comes
  from libcrypto `RAND_bytes` through the `crypto` module (section 9). Backoff
  jitter is not security material: each camera uses a xorshift64* PRNG seeded
  once at startup and has no RNG-failure path.
- No DNS. Camera IP and bind addresses are literals. This avoids resolver
  stalls and accidental cloud lookups.
- Per-connection output ring buffer with high/low watermarks. Never call
  `write` in a loop without checking `EAGAIN`.
- Camera read buffer 64 KiB; auth 520/256; prelogin 256/16; media 256/32;
  frame payload capped at 64 KiB per fragment (the 16-bit length field) and
  8 MiB per assembled frame.
  Audio payload is 496 bytes on the tested firmware (16-byte header + 480 bytes
  of A-law); size the audio buffer for at least 1 KiB and reject larger frames.
- All length arithmetic validated through the checked-arithmetic helper in
  `util` (`v380_util_size_add`: C23 `stdckdint.h` or compiler builtins
  behind the one reviewed conditional). It landed with M4 and the RTSP and
  RTP code uses it; the earlier modules bound every length by validated
  constants instead. No signed/unsigned truncation.
- RTSP request limits (section 11.5): a request head is at most 8 KiB, a
  body at most 64 KiB, and interleaved frames larger than 8 KiB are
  skipped in the stream instead of being buffered.

---


## 8. Protocol implementation

The normative byte layouts are in `docs/PROTOCOL.md`. Implementation order:

1. `auth`: build cmd 1167, parse cmd 1168, decode capabilities, classify
   results.
2. `password`: random 16-char key, 48-byte padded password, AES-128-ECB with
   the fixed envelope key, then AES-128-ECB with the random key; send
   `random_key || encrypted_password`.
3. `prelogin`: cmd 377/477 on a separate connection.
4. `media_login`: cmd 301/401, consume optional 6-byte ack, parse negotiated
   width/height/FPS/audio; send selector `0x1000` for app parity (it does not
   gate audio; filtering is local).
5. `stream_start`: cmd 303, 256-byte buffer, token `0x3001`.
6. `frame`: 12-byte fragment header, byte-wise resync, assembly by
   `total/current`, 16-byte media header parse (type and shared millisecond
   timestamp), AES-128-ECB 64/80-byte video decryption, H.264 validation, skip
   `0x5b` and unknown types without disturbing video.
7. `audio`: type-`0x1a` frames, 16-byte media header, contiguous AES-128-ECB,
   A-law validation, 20 ms (160-byte) repacketization, timestamp mapping.
8. `ptz`: 16-byte command frames on the live stream; queue and rate limit.

Protocol implementation must be independent of any prior decoder source. The
mock camera and unit tests are built from the spec, not from copied code.

---


## 9. Cryptography

- libcrypto EVP only. No custom AES, no table-based AES, no unauthenticated
  home-grown constructions.
- Password envelope (tested working construction):
  - 16-char random ASCII alphanumeric key.
  - Password bytes copied into a zeroed 48-byte buffer. Config validation
    caps passwords at 48 bytes; longer input is rejected, never truncated.
  - AES-128-ECB encrypt 48 bytes with `macrovideo+*#!^@` (no padding).
  - AES-128-ECB encrypt 48 bytes with the random key (no padding).
  - Field = random key (16) + encrypted block (48).
- Media key:
  - `key[0..4] = auth_ticket` (LE32).
  - `key[4..12] = 0x618123462c14795c` (LE64).
  - `key[12..16] = 0x82800df0` (LE32).
- Media encryption applies only when the auth-response version byte is greater
  than 30; older firmware is plaintext.
- Video payload: skip the 16-byte media header, then AES-128-ECB decrypt 64
  bytes of every 80-byte block; the 16 bytes between blocks are not decrypted.
  Leave a trailing partial 80-byte group untouched.
- Audio payload: skip the 16-byte media header, then decrypt the remaining bytes
  as **one contiguous AES-128-ECB run** (no 64/80 stride), rounded down to a
  whole 16-byte block. The tested frames are 480 bytes = 30 blocks. Using the
  video stride on audio produces noise; using contiguous mode on video produces
  undecodable H.264.
- The one-shot password envelope still allocates an EVP context per call (the
  reviewed rule 3 exception). The media path owns one context per configured
  stream: it is created at startup, re-keyed after each media login without
  reallocating, and decrypts with a strided 64/80-byte API in bounded batches
  instead of calling the 4 KiB-capped helper per block.
- Zeroize passwords, random keys, and media keys with `v380_crypto_zero()`
  (`OPENSSL_cleanse`) after use. Do not log keys, tickets, or passwords. The
  camera close path wipes the request copy and password envelope on every
  transition, including failed auth, prelogin, and media stages, not only
  after a successful auth.
- `RAND_bytes` for random key/session/SSRC; rejection sampling for the ASCII
  key to avoid modulo bias.
- Add NIST AES-128-ECB known-answer tests and a deterministic password-envelope
  vector in unit tests.

---


## 10. Media pipeline

### 10.1 Frame assembly

- Read a 12-byte outer header: magic `0x7f`, type, channel, total u16, current
  u16, payload length u16, 3 reserved bytes.
- Validate `total` in 1..4096, `current < total`, payload length <= 64 KiB,
  assembled size <= 8 MiB.
- Fragments of one frame arrive in TCP order; `current` must equal the next
  expected index. A mismatch, a duplicate, or bytes that are not a header drop
  the partial frame and resynchronize on the next `0x7f`. A `current == 0`
  fragment also starts a new frame and aborts any partial frame.
- Drop incomplete frames after 2 s (from the first fragment) and resynchronize.
- Assemble into a frame object and parse the 16-byte plaintext media header:
  global frame ID, media type, rate hint, and a 64-bit Unix-epoch-millisecond
  timestamp shared by audio and video. The header appears once at the start of
  fragment 0; continuation fragments are raw payload.
- Dispatch by outer type: `0x00`/`0x01` video, `0x1a` audio, `0x5b` discard,
  unknown/unsupported log and discard. Audio is always single-fragment
  (`total == 1`) on the tested firmware.
- Video: decrypt with the 64/80-byte stride, validate H.264 Annex-B start
  codes, and compute the keyframe flag from the inner/outer type. Decryption
  covers complete 80-byte groups only (64 encrypted bytes then 16 plaintext
  bytes); a trailing partial group is plaintext and is left as is. The stride
  starts after the 16-byte media header.
- Audio: decrypt contiguously, validate the A-law payload length, and hand the
  frame to the audio repacketizer. Audio failure must never affect video.
- Each configured stream owns one 8 MiB assembly buffer (allocated at startup,
  lazily committed) and one reusable AES context.
- Cache the latest SPS/PPS and keyframe metadata for late RTSP clients.

### 10.2 H.264 handling

- Accept Annex-B start codes (`00 00 01` or `00 00 00 01`).
- Detect NAL types 1 (non-IDR), 5 (IDR), 7 (SPS), 8 (PPS); reject malformed
  NAL lengths.
- Access unit = one assembled camera frame; marker bit on the last NAL of the
  unit.
- No transcoding. Pass bytes through unchanged after decryption.
- H.265 (outer types `0x18`, `0x28`, `0x29`, `0x5c` on some firmware) is
  detected and logged as unsupported in v1; the stream is not exposed. The
  detector recognizes H.265 VPS/SPS/PPS NAL headers
  (nal_unit_type 32..34, layer id 0, temporal_id_plus1 non-zero) before
  H.264 validation, so parameter sets that resemble H.264 NAL types are not
  published either. After the first detection the remaining frames of that
  streaming session are dropped without rescanning.

### 10.3 Audio

- Codec: G.711 A-law (PCMA), 8 kHz, mono, 8-bit. This is confirmed, not guessed:
  captured type-`0x1a` payloads decrypt to A-law silence on a quiet microphone
  (`0x55`/`0xd5`, PCM -8/+8). resp401's "audio bits = 16" does not describe the
  A-law payload width.
- Frame: outer type `0x1a`, channel 2, `total = 1`, 496-byte payload =
  16-byte media header + 480 bytes of ciphertext.
- Header: u32 frame ID, u16 media type `0x001a`, u16 rate hint (13..18), u64
  Unix-epoch-millisecond timestamp shared with video. Header is plaintext.
- Crypto: contiguous AES-128-ECB over the 480-byte payload (30 blocks), rounded
  down to whole blocks. Never use the video 64/80 stride for audio.
- RTP: payload type 8, clock 8000. Split 480 bytes into three 160-byte (20 ms)
  packets; the frame starts on the capture-clock timeline it shares with
  video (section 11.4) and the timestamp increments by 160 per packet; marker
  0; per-track sequence and SSRC. A frame follows the audio already sent
  contiguously: the camera's audio stamps jitter by up to a frame. When audio
  already sent is more than one frame ahead of the shared capture timeline
  (a fast camera audio clock or a pulled-down timeline), the frame is dropped
  whole and the skipped ticks are remembered so the camera's stamp jitter is
  not mistaken for a gap, keeping audio from drifting ahead of video.
- Startup: audio starts at the next frame after PLAY; no keyframe gate. Drop at
  most one pre-PLAY frame.
- The camera sends audio regardless of cmd 301 offset 22 (tested `0`, `0x1000`,
  `0x1001`; all identical). Keep sending `0x1000` for app parity, but when
  `audio = off`, discard type-`0x1a` frames locally and omit the SDP/ONVIF audio
  track. Video-only remains a fully supported mode and does not depend on
  camera-side muting.
- Legacy type `0x16` (20-byte header, reported ADPCM) is logged as unsupported
  and dropped; video continues. Do not let an unknown audio variant break the
  camera session.

### 10.4 Backpressure

- Per-client media queue: at most 9 MiB (a ring of 64 KiB chunks from a
  pool shared by all clients; the headroom over the 8 MiB frame cap holds
  the RTP/FU-A and interleaved framing), and an access unit is only queued
  whole.
- Audio uses a separate bounded queue so a slow audio path cannot crowd
  out keyframes. Audio packets are dropped before keyframes under backpressure,
  and the audio queue is capped at a few hundred milliseconds. A TCP audio
  slot records the bytes already written: a short write resumes at the unsent
  byte and never repeats the interleaved header into the previous packet.
- While a client's queue has stayed non-empty for more than 2 s,
  non-keyframes are dropped and counted; keyframes are still queued.
- If a client's queue has stayed non-empty for 10 s, it is closed and
  `client_slow` is logged at warning level. A keyframe that cannot be
  queued closes the client too (`queue_full`): keyframes are never
  dropped silently.
- The decision is the pure function `v380_rtsp_queue_decision()`; the
  camera stream and the other clients are never delayed.

---


## 11. RTSP server

### 11.1 URLs

Canonical:

```
rtsp://<host>:8554/cam/<camera-name>/<sd|hd>
```

Examples: `/cam/front/hd`, `/cam/drive/sd`.

Optional alias `/live` for a single-camera configuration may be added in a
later minor release; v1 keeps the explicit path.

### 11.2 Methods

- `OPTIONS`: public methods, `CSeq`.
- `DESCRIBE`: dynamic SDP; `Content-Base`; the target is
  `/cam/<name>/<quality>` with an optional trailing slash.
- `SETUP`: `RTP/AVP/TCP;interleaved=a-b` or `RTP/AVP[;UDP];unicast;
  client_port=a-b` (the first supported alternative of possibly several).
  The UDP pair is an even server port with RTCP on the next one. Returns
  `Session` and `Transport` with the random `ssrc` (hex). The target must
  be the stream or its `trackID=0`, else 404; multicast and unknown
  transports get 461.
- `PLAY`: start the stream subscription, `RTP-Info`, `Range: npt=now-`,
  then wait for the next keyframe. 455 before SETUP; a repeated PLAY is
  answered again.
- `TEARDOWN`: release the client, free UDP ports, send RTCP BYE.
- `GET_PARAMETER` / `SET_PARAMETER`: keepalive handling (any state).
- Malformed or oversized requests, and requests without `CSeq`, get 400
  and the connection is dropped; a `Session` header naming another
  session gets 454; unknown methods return 405 with `Allow`.

### 11.3 SDP

- H.264: payload 96, `H264/90000`, `packetization-mode=1`; include
  `profile-level-id` and `sprop-parameter-sets` when SPS/PPS are cached.
- PCMA: payload 8, `a=rtpmap:8 PCMA/8000/1`, `a=ptime:20`.
- `a=control:trackID=0` is the video track; `trackID=1` is the audio track;
  the session carries `a=control:*`.
- `a=range:npt=0-`.
- Include the audio track when audio is enabled in config and the cmd 301/401
  handshake succeeded. Do not block DESCRIBE waiting for an audio frame; audio
  is best-effort and may begin after PLAY. Omit the track entirely when audio
  is disabled.
- When SPS/PPS are not cached yet, the DESCRIBE answer is deferred for up
  to 2 s instead of blocking the loop: it is sent as soon as a frame with
  parameter sets is published, or without sprop when the wait runs out.
  A DESCRIBE that arrives while one is pending is answered after the
  pending one: the old answer is emitted with the cache as it stands, then
  the new request is handled normally, so the wait state can never outlive
  the request that set it. A SETUP or PLAY that arrives before the pending
  DESCRIBE answer gets 503; clients are expected to wait for the DESCRIBE
  response before setting up a track.

### 11.4 RTP/RTCP

- H.264: single NAL unit packets up to the MTU (1400 bytes, RTP header
  included) and FU-A fragments beyond it (1386 payload bytes each). Marker
  on the last packet of an access unit. STAP-A is not used: parameter
  sets that a keyframe lacks are sent as two single-NAL packets before it.
- PCMA: payload type 8, 160-byte packets (20 ms), timestamp increments by 160,
  marker 0. A 480-byte camera audio frame becomes three packets. Never send one
  60 ms packet. A frame starts where the previous one ended unless the camera
  left a gap of more than half a frame, which means audio frames are missing:
  its audio stamps jitter by up to a frame (60/90/30/0 ms on the tested unit).
- Timestamps (M9 decision): the camera's capture clock. Every media header
  carries the capture instant in Unix milliseconds, one clock for audio and
  video. The first unit published for a stream anchors that clock on the
  service's monotonic clock (`v380_rtp_timeline`, `src/rtsp/rtp.c`); a video
  unit is then stamped at its capture instant, never at or below its
  predecessor. This is right for any cadence, adds no latency, and keeps the
  link's delivery jitter out of the stream and out of recordings. Measured on
  the tested camera (WiFi link): frame intervals as delivered spread over
  2-317 ms (sd 24 ms on SD, 34 ms on HD) and every HD keyframe lands about
  160 ms after its stamp, while the capture stamps are regular to the
  camera's 5 ms clock tick (sd 5-6 ms). Video is 90 kHz and audio 8 kHz;
  both wrap naturally at 32 bits.
- The capture clock is trusted only as far as it agrees with the service
  clock:
  - A unit that arrives sooner after its capture than the anchor unit did, by
    more than 100 ms, pulls the timeline down to that limit: a leading
    timeline makes a client that schedules by sender reports hold every unit.
    The audio already sent stays, so the audio skips whole frames until it
    fits again. The audio check is against the mapped capture time, not only
    the anchor: when `audio_next` is more than one 60 ms frame ahead of it
    (a pulled-down timeline, or a camera whose audio frames arrive faster
    than their nominal 60 ms RTP duration), the frame is dropped
    (`rtsp_audio_dropped`); the ticks of dropped frames are added to the gap
    reference so normal audio-stamp jitter does not read as a camera gap, and
    the residual stays within one frame.
  - Trailing the service clock costs nothing and is left alone: a stall
    delivers its frames late and in a burst, and they keep their capture
    times. A timeline that trails by more than 1 s for five video units
    without catching up (a link that got slower) is re-anchored.
  - A capture interval that goes backwards, stands still (video; audio stamps
    may tie), or exceeds the service-clock interval by more than 500 ms is a
    step of the capture clock: the anchor takes it and the timeline goes on.
    Eight unusable intervals in a row abandon the capture clock for the
    session (`capture_clock_unusable`, warning): the service clock then
    stamps the units, as it did before M9. A stream that went down starts a
    new timeline.
- Why not the alternatives (measured against the mock on 2026-12-11 and on
  the real camera on 2026-12-14): the service clock alone carries the link's
  jitter into playback and recordings, and makes FFmpeg's CLI print `non
  monotonically increasing dts to muxer` about once a second on this camera
  (a client heuristic that guesses the output frame rate from the first
  twenty timestamps; no frame is lost by it). A frame grid needs the true
  rate, and the camera negotiates 20 fps but captures at 15: a grid then
  judders or runs ahead of the wall clock. With the capture clock the same
  four-minute recording of both streams shows no guard activity and none of
  those messages.
- Sequence numbers per client and per track, random initial value; SSRC random
  and independent per track. Both are drawn at SETUP so that the answer can
  name the SSRC.
- RTCP SR every 5 s while playing, per track. A report names one instant
  twice (RFC 3550 section 6.4.1): its NTP timestamp is the service's wall
  clock and its RTP timestamp the track's clock at that moment, so every
  report gives a client the same mapping of the stream's timeline onto wall
  time. Before M9 the RTP timestamp was that of the last packet sent, with
  the clock of now: FFmpeg re-based its timestamps by the age of that packet
  at every report, up to a frame, in audio and video alike. RTCP from the
  client (interleaved or UDP) is accepted, counted, and refreshes the
  session; BYE on teardown.
  UDP RTCP is accepted only from the control peer's address; datagrams from
  any other source are ignored and do not refresh the session. Report audio
  packet/octet counts under its own SSRC.
- TCP interleaved: `$<channel><length:u16be><packet>`; client frames on
  the data or RTCP channel are consumed and frames larger than 8 KiB are
  skipped in the stream.
- UDP: RTP and RTCP sockets per client; send to the address/port from
  SETUP; no multicast. UDP sockets have no writability watcher: a full
  socket buffer leaves the datagrams queued for the next access unit.
- Pacing follows the camera's frame rate: each access unit is queued and
  written as it is published, the kernel socket buffer and the bounded
  client queue absorb bursts, and epoll writability resumes a TCP client
  that blocked. There is no separate burst shaper in v1.

### 11.5 Security

- Without `auth_password_file`, RTSP is unauthenticated: bind to a trusted
  interface/firewall/WireGuard. When it is set, RFC 2617 MD5 Digest
  authentication is required for every RTSP request with the shared
  `auth_user`/`auth_password_file` credential; 401 responses carry
  `WWW-Authenticate` and live555's Content-Base Digest URI form is accepted.
- HTTP/ONVIF uses the same optional Digest credential, a `Host` header guard
  against DNS rebinding (listener literal or `localhost` on loopback), and
  requires `application/soap+xml` for ONVIF POSTs.
- Limits: 32 sessions per IP, 8 non-PLAYING per IP, request head 8 KiB,
  body 64 KiB, at most 64 headers, and 200 requests per client per 10 s
  (the client is dropped); sessions not reaching PLAY close 10 s after
  accept, idle playing sessions after 60 s.

---


## 12. HTTP, ONVIF, and PTZ

### 12.1 HTTP server

- HTTP/1.1, `Content-Length`, connection close; no chunked requests.
- Max request line 4 KiB, headers 8 KiB, body 64 KiB; 32 clients, 4 per IP.
- Listener bound to `http_bind` (default `bind`); `Host` must match the
  connection's literal local address, or `localhost` on loopback (403
  otherwise), blocking DNS rebinding.
- When `auth_password_file` is set, every endpoint requires HTTP Digest
  authentication (401 with a `WWW-Authenticate` challenge otherwise).
- `POST /onvif/*` requires `Content-Type: application/soap+xml` (415
  otherwise) to reject browser simple-request CSRF.
- Endpoints:
  - `/healthz` - 200 if the process is alive.
  - `/readyz` - 200 if at least one configured camera stream is streaming;
    503 otherwise, with a text reason.
  - `/metrics` - Prometheus text counters/gauges.
- No Web UI in v1.

### 12.2 ONVIF

- SOAP 1.2 over HTTP POST.
- Device service: `GetDeviceInformation`, `GetCapabilities`, `GetServices`,
  `GetSystemDateAndTime`.
- Media service: `GetProfiles`, `GetVideoSources`, `GetAudioSources`,
  `GetAudioEncoderConfigurations`, `GetAudioEncoderConfiguration`,
  `GetAudioEncoderConfigurationOptions`, `GetStreamUri`.
- PTZ service: `GetNodes`, `GetConfigurations`, `GetConfigurationOptions`,
  `ContinuousMove`, `Stop`, `GetStatus`.
- One media profile per configured camera/quality; `GetStreamUri` returns the
  RTSP URL.
- When audio is enabled, the profile includes an `AudioSourceConfiguration` and
  an `AudioEncoderConfiguration` (`G711`/PCMA, 8 kHz, mono, 64 kbit/s) so NVRs
  discover the second track. When audio is disabled, omit both. Keep the ONVIF
  profile and the SDP audio track consistent; advertising audio that SDP omits
  (or the reverse) confuses NVRs.
- Optional HTTP Digest authentication is provided by the shared
  `auth_password_file` credential. SOAP WS-Security UsernameToken is not
  implemented; without auth, bind to a trusted network.
- XML tokenizer limits: depth 32, element length 128, attribute count 16,
  text 4 KiB; reject DTD/entity declarations; no external entities.

### 12.3 PTZ

- Map ONVIF `ContinuousMove` x/y velocity to the 16-byte PTZ frames specified
  in `docs/PROTOCOL.md` §9: pan left `1001`/right `1002`, tilt up `1003`/down
  `1004`, neutral `1000`, step byte `0`.
- Movement is driven by repeated frames. `ContinuousMove` repeats the active
  direction frame at 5-10 Hz (the app uses 10 Hz) until `Stop` or the movement
  timer expires; both send a neutral frame.
- Zoom is not implemented in v1; `GetNodes` advertises pan/tilt only.
- Rate limit 5 commands/s per camera; stop timer default 500 ms; queue depth 8.
- `ptz_step = on` (per camera, default off) cuts every `ContinuousMove` to one
  300 ms step: three direction frames at 10 Hz, then neutral. On the tested
  v31 camera that is the shortest move that was never dropped (about 32 px at
  720p); a 0.2 s hold was dropped in half of the tries and a single frame
  never moves. The frame rate does not change the motor speed (5 Hz and 10 Hz
  covered the same distance), so the hold is the only speed control.
- PTZ requires an active camera stream. If none, return a SOAP fault/503.
- Keep the 377/477 prelogin connection open as the control channel and send
  the 16-byte `bc 00 ... 00` heartbeat about every 3 s. Drain/ignore inbound
  bytes; on control EOF/error, tear down and reconnect the stream. One control
  connection per media stream. In the 2026-12-14 test the PTZ frames reached
  the camera on the media socket but did not move it when the prelogin socket
  had been closed; see `docs/PROTOCOL.md` §4 and §9.
- PTZ hardware support varies by model; capability decoding decides whether
  endpoints advertise PTZ. Never assume a camera with an app PTZ button has
  motors.
- Light, starlight/IR, and image-orientation commands are captured in
  `docs/PROTOCOL.md` §9.1 (`0xc4`, `0xc5`, `0xbe`). They are not exposed in v1
  because they are physically visible actions; add them only behind explicit
  configuration in a later milestone.

---


## 13. Configuration and CLI

### 13.1 Format

Strict INI subset, no includes, no environment expansion, no multiline values:

```ini
[server]
bind = 127.0.0.1
# http_bind = 127.0.0.1     # optional; defaults to bind
rtsp_port = 8554
http_port = 8080
log_level = info
stream_mode = on_demand   # on_demand | always
# auth_user = v380          # optional; enables HTTP/RTSP Digest with the file
# auth_password_file = /etc/v380-restreamer/auth.password

[camera front]
id = <device-id>
ip = 192.0.2.10
port = 8800
username = <device-id>
password_file = /etc/v380-restreamer/front.password
streams = sd,hd
audio = on

[camera drive]
id = <device-id>
ip = 192.0.2.11
password_file = /etc/v380-restreamer/drive.password
streams = hd
audio = off
```

- Unknown keys/sections are errors with file/line.
- Duplicate camera names or IDs are errors.
- Server keys: `bind` (RTSP address, default `127.0.0.1`), `http_bind`
  (HTTP/ONVIF address, default `bind`), `rtsp_port` (default 8554),
  `http_port` (default 8080), `log_level`, `stream_mode`, optional
  `auth_user` (default `v380`, `[A-Za-z0-9._@-]`, 1..32 bytes) and
  `auth_password_file` (enables HTTP/ONVIF and RTSP Digest with the same
  password-file rules as camera credentials; `auth_user` without the file is
  an error).
- `id` is decimal, 1..2^32-1; `ip` is an IPv4 literal; `port` is the camera
  LAN command port (1..65535, default 8800); `streams` is a unique
  subset of `sd,hd`; `audio` is `on` or `off` (default `on`). With
  `audio = off`, still send selector `0x1000` (the camera ignores it), discard
  type-`0x1a` frames locally, and omit the PCMA track from SDP and ONVIF.
  `stream_mode` selects `on_demand` (default: connect when an RTSP client
  requests the stream, linger 5 s after the last client leaves, then return
  to `IDLE`) or `always` (connect every configured stream at startup).
- Password file: first line, trimmed CR/LF, 1..48 bytes, no NUL; must be a
  regular file with no permission bits for group or other (for example mode
  0600 or 0400).
  Empty password is an error. The 48-byte bound is the cmd 1167 envelope
  plaintext size (section 9); longer passwords are rejected at validation,
  never truncated. Named pipes and other non-regular files are rejected
  without blocking.
- No password on the command line, no password in the config file.

### 13.2 CLI

```
v380-restreamer --config <path> [--foreground] [--log-level <level>]
v380-restreamer --config <path> --check
v380-restreamer --version
v380-restreamer --help
```

- `--check` parses config and password files, resolves no network names, exits
  0/1.
- Default mode is foreground; systemd runs it directly. No daemonization.
- `--foreground` is accepted for clarity/backward compatibility.
- Credentials are never accepted as CLI arguments.

### 13.3 Limits

- Max cameras: 16.
- Max streams per camera: 2 (sd/hd).
- Max RTSP clients: 64.
- Max ONVIF/HTTP connections: 32 (4 per IP).
- Max queued bytes per client: 9 MiB for video (RTSP media chunks come from a
  shared pool of 1024 x 64 KiB, 64 MiB in total) plus a fixed 20-packet
  (400 ms) audio ring per client. The extra MiB over the frame cap holds the
  RTP/FU-A and interleaved framing of a maximum-size access unit.
- Event loop watcher table: 320 slots (32 camera streams + 32 control
  channels + 64 RTSP clients x up to 3 watchers for control + video/audio
  UDP RTCP + 32 HTTP + 2 listeners) and timer table 256 slots (16 cameras x
  (2 streams x 3 timers + 1 PTZ) + 64 RTSP + 32 HTTP + stats + watchdog =
  210), both enforced by compile-time static assertions in `src/service.c`.
- Max frame: 8 MiB; max fragment: 64 KiB; max audio payload: 1 KiB (496 bytes
  observed).
- Virtual memory reserved at startup: the shared RTSP chunk pool is 64 MiB
  and each configured stream owns an 8 MiB assembly buffer, so the maximum
  16-camera, two-stream configuration reserves about 320 MiB of address space
  (64 MiB + 8 MiB x configured streams). Pages are touched lazily and RSS
  stays much smaller; with `vm.overcommit_memory=2` or on a 512 MB device
  check that the reservation fits or configure fewer streams.

---


## 14. Security model

- Run as an unprivileged system user `v380` created by the installed
  `sysusers.d` entry; no root, no capabilities needed for port 8554/8080.
- systemd hardening: `CapabilityBoundingSet=`, `NoNewPrivileges`, `PrivateTmp`,
  `PrivateDevices`, `PrivateUsers`, `ProtectSystem=strict`, `ProtectHome=true`,
  `ProtectKernelTunables`, `ProtectKernelModules`, `ProtectKernelLogs`,
  `ProtectControlGroups`, `ProtectClock`, `ProtectHostname`,
  `ProtectProc=invisible`, `RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX`,
  `RestrictNamespaces`, `RestrictRealtime`, `RestrictSUIDSGID`,
  `LockPersonality`, `MemoryDenyWriteExecute`, `SystemCallArchitectures=native`,
  `SystemCallFilter=@system-service`, `UMask=0077`.
- Bind RTSP/HTTP to configured addresses (default `127.0.0.1`; recommend a
  LAN/WireGuard address and a firewall when serving other hosts).
- Credentials via `password_file` or systemd `LoadCredential`; no argv, no
  world-readable files.
- Zeroize secrets; never log packet bodies or passwords.
- Bounds-check every length; reject malformed frames/requests; cap XML depth
  and size; no DTD/entities.
- Rate-limit connections and PTZ commands; limit clients per IP.
- No TLS in v1; deploy on a trusted LAN or a WireGuard tunnel.
- Report vulnerabilities privately per `SECURITY.md`.

---


## 15. Observability

Structured logs to stderr/journald:

```
ts=... level=info component=camera camera=front event=auth_ok channels=1
ts=... level=warn component=camera camera=front event=reconnect delay_ms=...
ts=... level=info component=rtsp client=... event=play path=/cam/front/hd
```

- No secrets, no raw payloads.
- Counters: connects, auth failures by code, reconnects, video frames, audio
  frames, dropped video/audio packets, clients, RTSP requests, PTZ commands,
  malformed packets, unsupported audio variants.
- `/metrics` exposes Prometheus text; labels are camera names, never IDs.
- Rate-limit repetitive errors: identical component/event/fields keys emit at
  most one line per second, and the next emitted line carries
  `suppressed=N`. The default stderr sink is non-blocking after startup
  (`v380_log_init`); lines dropped from a full pipe increment `log_dropped`
  in the periodic server statistics.
- A camera whose capture clock cannot be used (section 11.4) logs
  `capture_clock_unusable` once per camera session. Every adjustment of a
  stream's timeline is logged as it happens (`timeline_adjusted`,
  `reason=pull_down|reanchor|step`, `by_ms=`): it tells a capture clock that
  steps from a link that changes.

---


## 16. Build, CI, and tooling

Reference build:

```bash
meson setup build --buildtype=release -Dwerror=true
meson compile -C build
meson test -C build --print-errorlogs
```

Development build:

```bash
meson setup build-asan --buildtype=debug -Db_sanitize=address,undefined
meson test -C build-asan
```

Checks:

- `-std=c23`, `-Wall -Wextra -Wpedantic -Wconversion -Wshadow -Wformat=2
  -Wundef -Wcast-qual -Wwrite-strings -Wvla -Walloca -Werror`: the last two
  make a variable-length array or `alloca` a build error (rule 3).
- `meson test --suite rules` is the Power-of-Ten gate
  (`tests/rules/check_rules.py`, section 16.1). It decides from the source
  text every rule that the text can decide, reads the reviewed exceptions from
  `tests/rules/exceptions.toml`, and fails on a row that exempts nothing
  anymore.
  Its self-test proves on fixtures that each class of violation is
  reported. CI runs it with every test run and as a named step of the
  analysis job.
- `cppcheck` and `clang-tidy` clean (zero findings) on every change;
  `scan-build` periodic (rule 10, §16.1). The reviewed check set lives in
  `.clang-tidy` and runs in CI.
- `valgrind --leak-check=full` on the unit suite in CI
  (`meson test --setup=valgrind --suite=unit`); integration runs under
  ASan/LSan.
- `clang -fsanitize=fuzzer,address,undefined -fno-sanitize-recover=all`
  for all nine parser/state harnesses (frame, audio, RTSP parser, RTSP server
  state machine, XML, HTTP request handler, config, camera responses and
  camera state machine in `tests/fuzz/fuzz_*.c`); each harness compiles the service sources in
  with `-DV380_ASSERT_ABORT` and runs as the `fuzz` Meson suite (a 15 s smoke
  run each; `FUZZ_SECONDS` tunes it) with a dedicated CI job of ten minutes
  per harness. Synthetic seeds live in
  `tests/fuzz/corpus_{frame,audio,rtsp,rtsp_server,xml,http,config,camera,camera_state}`.
  The Meson test timeout must exceed `FUZZ_SECONDS` (it is 900 s): a longer
  run is killed and reported as a timeout, which is how the original 600 s
  job failed.
- `gcovr` coverage job in CI: builds with `-Db_coverage=true`, runs the full
  test suite, enforces an 80% total line floor and per-area floors for
  protocol/crypto/RTSP, parsers, and the camera state machine
  (`tests/coverage_floor.py`), publishes the summary, and uploads the HTML,
  Cobertura XML and JSON reports as a workflow artifact.
- CI runs in containers on GitHub-hosted runners (GitHub only provides
  Ubuntu VMs, so the host is not the build environment); every container
  image is pinned by digest and bumped deliberately. The Arch matrix runs
  current GCC and Clang with valgrind, clang-tidy/cppcheck, sanitizers, and
  the fuzz job. A portable matrix runs the pinned build and test suite on
  Debian stable (GCC 14, distro Meson) and Ubuntu 24.04 (Clang 18, x86_64 and
  arm64 runners; a pinned Meson from PyPI because the distro package predates
  1.6). clang-tidy covers `src/*.c` and `src/*/*.c` (the RTSP sources live in
  a subdirectory).
- SPDX license headers are checked in CI. Markdown lint for docs is pending
  (no Markdown linter is packaged for the CI container yet).

### 16.1 Power-of-Ten coding rules

The implementation follows the ten Power-of-Ten rules. The rules govern all
service code (`src/`, `include/`); test, fuzz, and mock harnesses follow them
where practical and may use standard `assert()` and callbacks.

1. **Simple control flow.** No `goto`, no `setjmp`/`longjmp`, no direct or
   indirect recursion; heap operations, parsers, and walks are iterative.
   Early error returns are allowed.
2. **Bounded loops.** Every loop has a statically provable upper bound. Loops
   over runtime data carry an explicit cap in the loop header: a bounded
   buffer length, or a named iteration cap that is reached either as an
   error return (an overlong line, a signal storm, a random draw that cannot
   succeed) or as a work budget whose remainder waits for the next wake
   (timer and socket drains). No `for (;;)` or `while (1)`. The single
   documented exception is the reactor's top-level `epoll_wait` loop,
   `while (!loop->stop)`, which intentionally runs until a stop request; its
   per-iteration work is bounded.
3. **No dynamic allocation after initialization.** Memory is allocated only
   during startup (config load, pool sizing). Frame pools, queues, and
   connection storage are fixed-capacity structures sized from the §13.3
   limits; exhaustion drops data or refuses new work. No VLAs, no `alloca`,
   no unbounded stack buffers for network data. Every allocation has an
   owner and a cleanup path; tests run under ASan/LSan. One reviewed
   exception: libcrypto allocates its EVP context internally per call; this
   is acceptable for the one-shot password envelope and the one-shot Digest
   MD5 calculation, while the M3 media path must own and reuse a context per
   stream (section 9). The gate lists every function that calls a heap entry
   point in the allocation table in `tests/rules/exceptions.toml`.
4. **Function length.** No function exceeds 60 lines (one printed page).
5. **Assertions.** `V380_ASSERT(cond)` (defined in `include/v380/assert.h`)
   is reserved for program invariants: internal state that must hold if the
   code is correct (pool bounds, slot/state consistency, unreachable enum
   arms). On failure it logs file, line, and the condition, and evaluates to
   false so the enclosing function can return an error to its caller; a build
   compiled with `-DV380_ASSERT_ABORT` (fuzz harnesses and debug builds)
   aborts after logging instead. Untrusted external input (network bytes,
   configuration, files, RTSP/HTTP requests) is validated with ordinary
   error returns and never with `V380_ASSERT`; parameter validation stays at
   module boundaries using explicit error returns, while static helpers whose
   callers are in the same file rely on the caller's contract instead of
   repeating NULL checks. There is no fixed assertion density: the earlier
   "two per function" average produced defensive noise and was removed.
   `NDEBUG` does not disable assertions. The facility is implemented with
   zero assertions of its own so it cannot re-enter itself (rule 1), and
   pure arithmetic helpers carry none because they have no meaningful Boolean
   precondition.
6. **Scope.** Data objects are declared at the smallest scope that works; no
   object is reused for incompatible purposes. No global mutable state except
   the single service instance owned by `main` and the logging configuration
   (level and sink), which is set once at startup; the sink setter exists for
   unit tests. The object table in `tests/rules/exceptions.toml` names them
   for the gate.
7. **Return values and parameters.** Every non-void return value is checked;
   deliberate ignores are `(void)`-cast, with a comment where the reason is
   not evident from the callee. The pointer-returning `memcpy`, `memmove` and
   `memset` may be plain statements because their result is conventionally
   ignored. `[[nodiscard]]` on status-returning functions; explicit error
   enums. Module-boundary functions validate their parameters and return
   error codes; no `strcpy`, `sprintf`, `gets`; use bounds-checked helpers.
   Fixed-width integers everywhere. The gate rejects a call statement that
   discards the result of a callee not known to return `void` or listed as
   conventionally ignored.
8. **Preprocessor.** Only `#include`, include guards, simple object-like
   macros, and the two reviewed function-like macros below; no token pasting,
   no variadic or recursive macros. Conditional compilation is limited to the
   allowlist below; any new directive needs a justification in review.
   Function-like macros are permitted only for the rule 5 assertion facility
   (`V380_ASSERT(cond)`, which needs `#cond`, `__FILE__`, and `__LINE__`) and
   for the printf-format annotation (`V380_PRINTF_FMT(a, b)`); both expand to
   complete syntactic units and contain no token pasting.
9. **Pointers and dispatch.** At most one level of pointer dereference; no
   `T **` anywhere (cross-references use arrays of handles/indices); no
   dereference hidden in macros or typedefs. The sole exception is the
   `argv` chain required by the C `main` signature: `main(int, char **)` and
   `parse_args(int, char *const argv[], ...)` may pass it; every other API
   uses spans by value or single-level out-pointers. Function pointers are
   limited to the reviewed module sink tables (`v380_camera_sink`,
   `v380_rtsp_sink`, `v380_onvif_ptz_sink` in `include/v380/`), listed field
   by field in the `callbacks` table of `tests/rules/exceptions.toml`; they
   let modules receive explicit output/demand/PTZ sinks from the service or a
   test harness without cyclic dependencies. Everything else uses static
   calls: the loop performs exactly one static call
   `v380_service_dispatch(kind, id, events)` and the service routes with a
   bounded `switch` over a closed enum, so the call graph stays statically
   analyzable.
10. **Warnings and analysis.** Compile from day one with the strict warning
    set and `-Werror` (zero warnings); keep at least one static analyzer
    (`cppcheck` or `clang-tidy`) clean at all times. Findings are fixed, not
    silenced, even when the analyzer is wrong: rewrite the construct.

Allowlists. The reviewed exceptions live in `tests/rules/exceptions.toml`
as four arrays (`directives`, `allocation`, `objects`, and `callbacks`);
each row names one exemption and its source location. A row that exempts
nothing anymore fails the gate as stale, so the file cannot outlive the
code. An optional `count` field gives the number of uses a row exempts
(default 1). The categories are conditional compilation (rule 8), heap entry
points (rule 3), mutable file-scope objects (rule 6), and function-pointer
fields of the reviewed callback sink tables (rule 9). A new callback field
needs a row with a justification; anonymous function pointers and pointers
elsewhere are not allowed.

The gate. `tests/rules/check_rules.py` runs as the `coding-rules` test
(`meson test --suite rules`). It reads `src/`, `include/` and
`tests/rules/exceptions.toml`, and fails on:

- rule 1: `goto`, `setjmp`/`longjmp`, or a cycle in the static call graph;
- rule 2: `for (;;)` or `while (1)`, whose header shows no bound;
- rule 3: a heap entry point of the C library, POSIX or libcrypto called
  outside the allocation table (VLAs and `alloca` are compiler errors);
- rule 4: a function longer than 60 lines of code, blank lines and comments
  not counted;
- rule 5: not mechanically checked; invariant-only use of `V380_ASSERT`, no
  density target, is reviewed;
- rule 6: a file-scope object without a leading `const` outside the object
  table;
- rule 7: a call statement that discards its result unless the callee is
  known to return `void` (defined in the scanned code or listed in the
  script as an external void or conventionally ignored function) or the call
  is cast to `(void)`;
- rule 8: a missing include guard, a conditional outside its table, another
  function-like macro, token pasting, stringizing outside `V380_ASSERT`, a
  variadic or recursive macro, `#undef` or `#pragma`;
- rule 9: two adjacent `*` (except `argv` in `main` and `parse_args`), a
  function-pointer declarator outside a listed callback table field, or a
  pointer typedef.

The call-graph check follows direct calls; the reviewed sink callbacks are
the only indirect calls and are listed in the callbacks table. What the text
cannot decide stays with review: the bounds of conditional loops (rule 2),
which listed allocation functions may run after startup (rule 3), the reason
for a `(void)` cast (rule 7), that macros expand into complete syntactic
units (rule 8), and pointer depth inside expressions (rule 9). Rule 10 is the
compiler and analyzer gate. The
`coding-rules-selftest` test proves on the fixtures under
`tests/rules/fixtures/` that each class of violation is reported and that
clean neighbours are not.

---


## 17. Testing strategy

### Unit tests

- Config parser: valid/invalid, unknown keys, duplicate sections, permissions,
  FIFO/non-regular files (no blocking), the 4096-line and 64-character name
  boundaries, and equal rtsp/http ports.
- CLI: `--version`, `--help`, `--check`, option parsing, duplicate options,
  empty option values, and exit codes.
- Endian/buffer helpers, overflow checks.
- Crypto: FIPS-197 KAT; random bytes/alphanumeric draws; every `rand_below`
  bound that divides 256 and the 255/256 boundaries.
- Camera: documented backoff base (1, 2, 4, 8, 16, 30 s) and cap.
- Loop: watcher generation, timer handling, timer-table capacity (128), and
  clean stop versus non-zero abort.
- Password envelope: deterministic vector; static-key AES vector; random key
  charset.
- Auth packet builder/parser: fields, results 1001/1011/1012/1018, short reads.
- 377/477, 301/401, 303 builders/parsers; optional 6-byte ack.
- Frame parser: fragment assembly, missing/duplicate/out-of-order, max sizes,
  byte-wise resync, `0x5b`/unknown-type skip, timeout.
- Media header: frame ID/type/rate, 64-bit epoch-millisecond timestamp, same
  clock for audio and video, consecutive IDs across tracks.
- Media decryption: synthetic 80-byte blocks; known AES vector; video 64/80
  stride; 16-byte media header skip; trailing partial-group behavior;
  damaged-frame behavior (ECB has no integrity check, so corruption surfaces as
  H.264 validation failures when it breaks framing, or as decoder artifacts
  otherwise).
- Audio parsing: type `0x1a`, 496-byte payload, 16-byte header, 480-byte
  payload, A-law silence (`0x55`/`0xd5`) vector, contiguous AES-128-ECB,
  malformed/short/non-block lengths, `0x16` unsupported path.
- Audio RTP: 480 bytes -> 3x160, timestamp +160 per packet on the timeline
  shared with video, payload type 8, marker 0, sequence wrap, independent
  SSRC.
- Capture-clock timeline (`v380_rtp_timeline`): capture intervals survive
  arrival jitter and a stall with a catch-up burst; both tracks share it;
  a leading unit pulls it down and audio more than one frame ahead of the
  capture timeline drops whole frames, including under slow audio clock
  drift with stamp jitter; a lag that stays re-anchors it; a capture clock
  that steps is corrected on either track;
  a stuck one is abandoned; a reset starts over. At the server: a unit
  reaches subscribers with its capture time, and a stream that went down
  starts a new timeline. A sender report's RTP timestamp is its track's
  clock and its NTP time the wall clock of the same instant.
- H.264 validation: start codes, NAL types, SPS/PPS, keyframe detection.
- RTSP parser: methods, headers, CSeq, Session, Transport, interleaved frames,
  malformed/oversized requests.
- SDP generation: H.264 + PCMA, sprop, profile-level-id, audio present only when
  enabled.
- RTP: FU-A boundaries, marker, sequence wrap, timestamp wrap.
- HTTP/XML: parser limits, SOAP dispatch, PTZ mapping.

### Mock camera

- A test-only C program (or a Python script using only the standard library)
  listening on loopback and serving scripted 1168/477/401/frames.
- Scenarios: success; auth 1011/1012/1018; missing prelogin; 6-byte ack vs none;
  partial writes; delayed responses; EOF mid-frame; malformed lengths; repeated
  reconnects; two cameras in parallel; a camera that closes before reading the
  request; two parallel streams.
- Audio scenarios: cmd 301 selector `0`/`0x1000` both ignored for gating (mock
  camera always sends audio, matching the real device); interleaved type-`0x1a`
  frames; A-law silence and tone; 480-byte frames; malformed/short audio;
  `0x16`/unsupported variant; audio stops mid-session without breaking video.
- Synthetic H.264 fixtures: SPS/PPS/IDR/P frames with Annex-B start codes; no
  real camera data. Synthetic audio: A-law silence and a generated tone, never
  captured microphone data.
- Integration test starts the service with a temporary config, connects an
  in-tree RTSP test client, checks SDP/RTP for both tracks, A/V timestamp
  continuity, teardown, and logs/stats. Also run once with `audio = off` and
  assert a single video track.

### Fault injection

- TCP proxy between service and mock camera that drops/reset/delays connections
  and truncates writes.
- Assert bounded backoff, no busy loop, no fd/memory leak, recovery.
- Slow RTSP client that stops reading; assert P-frame drops and eventual
  disconnect, while other clients continue.

### Fuzzing

- `fuzz_frame`, `fuzz_audio`, `fuzz_rtsp`, `fuzz_rtsp_server` (RTSP server
  state machine over a loopback connection), `fuzz_http` (full HTTP request
  through the loopback handler: head/body, Content-Length and partial reads,
  `/healthz`, `/readyz`, `/metrics` and ONVIF routing), `fuzz_xml`,
  `fuzz_config`, `fuzz_camera` (cmd 1168/477/401 response parsers), and
  `fuzz_camera_state` (camera read paths over a socketpair) harnesses.
- Synthetic seed corpora live in `tests/fuzz/corpus_*`; CI runs 10 minutes
  per harness, and the local `fuzz` suite runs 15 seconds each by default.
- No crashes, no sanitizer reports, no timeouts.

### Real-camera acceptance (manual)

- One short session per quality; `ffprobe` and VLC. Assert two tracks: H.264 and
  PCMA 8 kHz mono; `audio = off` must expose only video by dropping type-`0x1a`
  locally. The camera sends audio with selector `0` too, so do not use the
  selector as an on/off test. Check A/V alignment over a few minutes.
- Parallel SD+HD test (short; camera may limit sessions).
- Reconnect test: unplug network/restart camera, verify service recovers.
- PTZ test only if the model advertises motors; small movement then stop.
- No port scans, no packet bursts, respect the camera's fragility.

### Soak

- 24 h against mock camera with 4 cameras x 2 streams, audio enabled, and 8
  clients; RSS/CPU/fd stable; no leaks; audio/video queues bounded.
- 1 h real camera (or as camera tolerates); no service restart.

---


## 18. Performance targets

| Metric | Target |
|---|---|
| Cameras | 4 |
| Streams | 8 (4 x SD+HD) |
| RTSP clients | 8 concurrent |
| HD latency | < 250 ms server-side |
| CPU on Pi 4 | < 20% for 2 cameras SD+HD |
| RSS | < 128 MiB |
| Startup to ready | < 2 s |
| Reconnect after camera return | < 40 s (30 s backoff cap + up to 20% jitter) |
| Frame drops | 0 for keyframes; P-frame drops only under client backpressure |
| Leaks | 0 under ASan/LSan/valgrind |

---


## Appendix A - Module/data flow summary

```
config -> camera[] -> camera_stream[] -> frame_bus (video+audio) -> rtsp_client[]
                          |                        |
                          +-> ptz_queue            +-> metrics
                          +-> stats                +-> keyframe/param-set cache
```


## Appendix B - Independence from existing implementations

This repository does not link to, translate, vendor, or derive code from any
existing V380 decoder. The wire protocol is implemented from
`docs/PROTOCOL.md`; the build has no runtime dependency on a prior decoder.
Behavioral observations are reduced to the specification before implementation.
The protocol is small enough to implement directly with libcrypto and POSIX
sockets.
