# V380 Restreamer

A clean-room, pure C23 Linux service for V380 cameras over the local network.
It will authenticate directly to the camera on TCP 8800 and republish H.264
video and G.711 A-law (PCMA) audio over RTSP, with optional ONVIF and PTZ,
without using the vendor cloud.

## Status

Under development. Milestones **M0** through **M8** are implemented (with the
unattended 24 h mock soak harness ready in `tests/integration/soak_mock.sh`):
config, logging, the epoll reactor, authentication (cmd 1167/1168), prelogin
(cmd 377/477), media login (cmd 301/401 with the optional 6-byte zero ack),
the cmd 303 stream start, the frame and audio layers, the RTSP server,
multi-camera/parallel-stream operation, the HTTP/ONVIF/PTZ endpoints, and
hardening/packaging (all six libFuzzer harnesses, systemd sandbox unit, man
page, `SECURITY.md`, `docs/DEPLOYMENT.md`, and Meson install rules).
Multiple cameras and parallel SD+HD streams run independently under either
`stream_mode = always` (every configured stream connects at startup) or
`stream_mode = on_demand` (default: streams stay `IDLE` until an RTSP
`DESCRIBE`/`SETUP` arrives and return to `IDLE` after a 5 s linger once the
last client leaves). Media bytes are assembled from 12-byte fragments, parsed
for the 16-byte media header, and dispatched by outer type. Media encryption is
version-gated: firmware whose cmd 1168 device version is greater than 30 sends
AES-128-ECB ciphertext, while older firmware streams plaintext. Video frames
(`0x00`/`0x01`) are decrypted with AES-128-ECB over 64 of every 80 bytes (one
reused EVP context per stream), validated as H.264 Annex-B, and reduced to an
SPS/PPS/keyframe cache; H.265 parameter-set headers are detected and logged as
an unsupported codec instead of being published. Audio frames (`0x1a`) are
decrypted with contiguous AES-128-ECB under the same media key and repacketized
from 60 ms G.711 A-law (PCMA, 8 kHz mono) frames into 20 ms (160-byte) RTP
packets; malformed or legacy `0x16` audio frames are dropped without affecting
video, and `audio = off` drops `0x1a` locally and omits the audio track from SDP
and ONVIF. RTSP clients (TCP interleaved or unicast UDP) receive H.264 video
(`trackID=0`) and, when offered and set up, PCMA audio (`trackID=1`) over RTP
with shared publish-clock timestamps: video starts from the next keyframe with
parameter sets ahead of it, audio starts on the next frame without waiting for
a keyframe, sender reports go out per track every five seconds, and a client
that stops reading is dropped without affecting the camera or the other clients
(while preserving TCP interleaved framing boundaries across partial writes and
camera reconnects). An HTTP/1.1 server on `http_port` serves `/healthz`,
`/readyz`, Prometheus `/metrics` (camera names only, never device IDs), and
ONVIF SOAP 1.2 Device/Media/PTZ endpoints (`/onvif/device_service`,
`/onvif/media_service`, `/onvif/ptz_service`) backed by a bounded iterative XML
tokenizer that rejects DTD/entity declarations and a rate-limited (5 cmd/s,
depth 8, 500 ms auto-stop) PTZ queue gated by cmd 1168 PTZ capability.
Cumulative per-stream and server counters are logged every 30 s and on clean
shutdown. Malformed fragments, audio frames, XML, config files, and HTTP/RTSP
requests are dropped and resynchronized; clang libFuzzer harnesses in
`tests/fuzz` cover the frame, audio, RTSP, XML, HTTP, and config parsers.

Next: M9 (real-camera acceptance testing and `v1.0.0` release) plus the
unattended 24 h run of `tests/integration/soak_mock.sh`.
See `PLAN.md` for the milestone plan and section 16.1 for the coding rules.

## Streams

Every configured camera quality is published as

```
rtsp://<host>:<rtsp_port>/cam/<camera-name>/<sd|hd>
```

for example `rtsp://192.0.2.1:8554/cam/front/hd`. There is no RTSP
authentication in v1: bind to a trusted interface, a VPN, or a firewall
(see `docs/CONFIGURATION.md`).

The mock camera streams a synthetic 160x90 H.264 clip with 8 kHz mono PCMA
audio (a 400 Hz tone) that standard players accept, so the service can be
tried without a camera:

```bash
build/tests/mock/mock_camera 0 1001 stream:2000   # prints "ready <port>"
# write a config with ip = 127.0.0.1 and port = <port>, then:
ffprobe -rtsp_transport tcp rtsp://127.0.0.1:8554/cam/front/sd
```

`stream:2000` plays the clip for 100 s before the mock closes the media
connection and the service reconnects; see the header of
`tests/mock/mock_camera.c` for the other modes.

## Planned capabilities

- Direct LAN operation, no cloud or Internet dependency
- SD 640x360 and HD 1280x720 streams (20 fps negotiated; ~16.7 fps measured)
- Multiple cameras and parallel SD+HD streams
- RTSP (TCP interleaved and UDP), H.264 + PCMA (G.711 A-law, 8 kHz mono)
- Bounded reconnect/backoff and client backpressure
- Optional ONVIF device/media/PTZ endpoints
- Strict config validation and secret handling
- C23, Linux/POSIX, OpenSSL libcrypto, no FFmpeg/GStreamer

Non-goals for v1: vendor cloud/P2P, H.265, transcoding, recording, snapshot/
MJPEG, a web UI, and full ONVIF conformance.

## Documentation

- [PLAN.md](PLAN.md) - architecture, milestones, testing, risks
- [docs/PROTOCOL.md](docs/PROTOCOL.md) - clean-room LAN wire specification
- [docs/CONFIGURATION.md](docs/CONFIGURATION.md) - config format and CLI
- [docs/DEPLOYMENT.md](docs/DEPLOYMENT.md) - installation, systemd sandboxing, firewall, NVR setup
- [SECURITY.md](SECURITY.md) - threat model and private vulnerability reporting
- [CONTRIBUTING.md](CONTRIBUTING.md) - clean-room and coding rules
- [man/v380-restreamer.1](man/v380-restreamer.1) - manual page

## Building

Requirements: Linux, GCC >= 14 or Clang >= 18, Meson >= 1.4, Ninja, and a
C23-capable libc providing `memset_explicit` (glibc >= 2.43; Arch currently
ships 2.44).

`-Werror` is on by default. CI runs every job inside an `archlinux:latest`
container because GitHub-hosted runners only provide Ubuntu VMs; the build
environment, compiler, libc, Meson, and analyzers are Arch's.

```bash
meson setup build
meson compile -C build
meson test -C build
cp packaging/v380-restreamer.conf.example v380.conf
# create the password file named in v380.conf with mode 0600
./build/src/v380-restreamer --config v380.conf --check
```

The unit tests include an RTSP server suite that runs the server on a
loopback event loop, and the integration tests play the mock stream with
an in-tree RTSP client (`tests/integration/rtsp_probe.c`) over TCP and
UDP. When `ffprobe` and `ffmpeg` are installed, an additional test has a
real FFmpeg client play the mock stream over both transports, and when
`cvlc` is installed another does the same with VLC.

The `rules` suite is the coding-rules gate. `tests/rules/check_rules.py`
reads `src/` and `include/` for the Power-of-Ten rules (PLAN.md section
16.1) that the source text can decide (function length, assertion average,
recursion, heap calls, mutable globals, discarded return values, the
preprocessor, pointer declarators) and takes its exceptions from the
allowlist tables of that section.

Sanitizer build:

```bash
meson setup build-asan --buildtype=debug -Db_sanitize=address,undefined
meson test -C build-asan
```

Valgrind (unit suite; the test setup is defined when `valgrind` is installed):

```bash
meson test -C build --setup=valgrind --suite=unit
```

On Arch, valgrind needs the distribution's debuginfo for the stripped
`ld.so`; interactive shells get it from `/etc/profile.d/debuginfod.sh`. In a
non-login shell set `DEBUGINFOD_URLS=https://debuginfod.archlinux.org` (or the
contents of `/etc/debuginfod/archlinux.urls`) before running the suite.

The fuzzers are built when the compiler is clang (GCC has no libFuzzer
runtime): `fuzz_frame` for the fragment parser, `fuzz_audio` for the audio
decoder and PCMA packetizer, `fuzz_rtsp` for the RTSP request, URL, SDP, and
RTP packetization code, `fuzz_xml` for the bounded XML tokenizer and ONVIF
SOAP dispatcher, `fuzz_http` for the HTTP/1.1 request parser, and `fuzz_config`
for the INI configuration and password-file parser. They run as the `fuzz`
suite for 15 seconds each; `FUZZ_SECONDS` lengthens the run, and CI uses a
dedicated job that fuzzes each parser for ten minutes.

```bash
CC=clang meson setup build-clang
meson test -C build-clang --suite fuzz
```

## Troubleshooting

- FFmpeg prints `non monotonically increasing dts to muxer` a few times a
  minute on this stream. It is a client heuristic: ffmpeg guesses an output
  frame rate that does not divide the camera's real cadence, so two frames
  can round to one output timestamp. No frame is lost; `-c:v copy`,
  `-fps_mode vfr` or `-enc_time_base demux` avoid it.

## License

**GPL-2.0-only**. This project is not "or later". See [LICENSE](LICENSE).

The implementation is written from wire observations and the protocol notes in
this repository. It does not link to, translate, or vendor any prior V380
decoder implementation.
