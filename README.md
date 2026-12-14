# V380 Restreamer

A clean-room, pure C23 Linux service for V380 cameras on the local network. It
logs in to the camera directly on TCP 8800 and republishes H.264 video and
G.711 A-law (PCMA) audio over RTSP, with ONVIF and PTZ, without the vendor
cloud.

## Status

Pre-release, version 0.1.0. Everything described below is implemented and
covered by the test gates. What is left before the `v1.0.0` tag is listed
under [Roadmap](#roadmap).

Verified on a real camera (v31 firmware, HD 1280x720 and SD 640x360):

- A 21-hour run with SD and HD in parallel: the service dropped no frames and
  its memory use stayed flat, and it reconnected by itself after each of the
  camera's link drops (the tested camera drops about every half hour).
- ONVIF PTZ pan and tilt in all four directions, confirmed on captured frames.

Not yet verified on a real camera: `audio = off`.

## What it does

**Camera sessions.** Every configured stream (SD, HD) holds three TCP
connections to the camera: a short authentication, a control channel kept open
with a heartbeat every 3 s, and the media connection, which also carries the
app's audio-enable command and PTZ frames. When the control or media
connection is lost, the stream reconnects with bounded exponential backoff.

**Media.** Video is decrypted where the firmware encrypts (AES-128-ECB over 64
of every 80 bytes), validated as H.264 Annex-B and published unchanged;
nothing is transcoded. Audio (G.711 A-law, 8 kHz mono) is repacketized into
20 ms RTP packets and shares the video clock. Malformed or unsupported frames
are dropped and the parser resynchronizes without disturbing video. H.265 is
detected and reported as unsupported.

**RTSP server.** Each stream is published at
`rtsp://<host>:<rtsp_port>/cam/<camera>/<sd|hd>` for TCP-interleaved and
unicast UDP clients, several clients per stream. There is no RTSP
authentication: bind to a trusted interface, a VPN, or a firewall.

**HTTP and ONVIF.** `http_port` serves `/healthz`, `/readyz`, Prometheus
`/metrics` (camera names only, never device IDs) and ONVIF SOAP 1.2 Device,
Media and PTZ endpoints. PTZ is offered only for cameras that advertise it.

**PTZ.** A move repeats the camera's direction frame at 10 Hz, as the official
app does, until the client stops it or its timeout expires. By default a move
lasts as long as the client asks (press and hold). With `ptz_step = on` for a
camera, every move is cut to one 300 ms step, about 32 px at 720p on the
tested camera, so one press is one small nudge.

**Operation.** Strict INI configuration with password files, structured logs
with counters every 30 s, `stream_mode = on_demand` (a stream runs only while
an RTSP client wants it) or `always`, up to 16 cameras with two streams each,
a sandboxed systemd unit and a man page.

**Code.** C23 on Linux/POSIX with OpenSSL libcrypto only; no FFmpeg or
GStreamer. No heap allocation after start-up, no recursion and bounded loops,
checked by the `rules` test suite where the source text allows.

## Roadmap

Before the `v1.0.0` tag (milestone M9 in `PLAN.md`):

- Check `audio = off` on a real camera.
- Settle the RTP timestamp policy for a camera whose frame cadence is not
  regular at the negotiated frame rate.
- An unattended 24-hour run of the mock soak harness,
  `tests/integration/soak_mock.sh`.

Later:

- White light, starlight/IR and image-orientation commands (captured in
  `docs/PROTOCOL.md`, not exposed yet).
- PTZ zoom and diagonal moves, where the camera supports them.
- H.265, multi-lens cameras and RTSP authentication.

Not planned: vendor cloud or P2P, transcoding, recording, snapshots or MJPEG,
a web UI, full ONVIF conformance.

## Trying it without a camera

The mock camera streams a synthetic 160x90 H.264 clip with 8 kHz mono PCMA
audio that standard players accept:

```bash
build/tests/mock/mock_camera 0 1001 stream:2000   # prints "ready <port>"
# write a config with ip = 127.0.0.1 and port = <port>, then:
ffprobe -rtsp_transport tcp rtsp://127.0.0.1:8554/cam/front/sd
```

`stream:2000` plays the clip for 100 s, then the mock closes the media
connection and the service reconnects. The other modes are listed at the top
of `tests/mock/mock_camera.c`.

## Documentation

- [PLAN.md](PLAN.md) - architecture, milestones, testing, risks
- [docs/PROTOCOL.md](docs/PROTOCOL.md) - clean-room LAN wire specification
- [docs/CONFIGURATION.md](docs/CONFIGURATION.md) - config format and CLI
- [docs/DEPLOYMENT.md](docs/DEPLOYMENT.md) - installation, systemd sandboxing, firewall, NVR setup
- [SECURITY.md](SECURITY.md) - threat model and private vulnerability reporting
- [CONTRIBUTING.md](CONTRIBUTING.md) - clean-room and coding rules
- [man/v380-restreamer.1](man/v380-restreamer.1) - manual page

## Building and testing

Requirements: Linux, GCC >= 14 or Clang >= 18, Meson >= 1.6, Ninja, and a
C23-capable libc providing `memset_explicit` (glibc >= 2.43).

```bash
meson setup build
meson compile -C build
meson test -C build
cp packaging/v380-restreamer.conf.example v380.conf
# create the password file named in v380.conf with mode 0600
./build/src/v380-restreamer --config v380.conf --check
```

`meson test` runs the unit tests (including an RTSP server suite on a loopback
event loop), integration tests that play the mock stream through the in-tree
client `tests/integration/rtsp_probe.c` over TCP and UDP, extra runs with
FFmpeg and VLC when they are installed, and the `rules` suite, which checks
the Power-of-Ten rules of `PLAN.md` section 16.1. CI runs the same suite with
`-Werror` in an `archlinux:latest` container, plus a job that fuzzes each
parser for ten minutes.

The other gates:

```bash
meson setup build-asan --buildtype=debug -Db_sanitize=address,undefined
meson test -C build-asan
meson test -C build --setup=valgrind --suite=unit   # needs valgrind
CC=clang meson setup build-clang
meson test -C build-clang --suite fuzz
```

On Arch, valgrind needs the distribution's debuginfo for the stripped
`ld.so`; interactive shells get it from `/etc/profile.d/debuginfod.sh`. In a
non-login shell set `DEBUGINFOD_URLS=https://debuginfod.archlinux.org` (or the
contents of `/etc/debuginfod/archlinux.urls`) before running the suite.

The fuzzers exist only in the clang build: `fuzz_frame`, `fuzz_audio`,
`fuzz_rtsp`, `fuzz_xml`, `fuzz_http` and `fuzz_config` cover the frame, audio,
RTSP, XML, HTTP and config parsers. They run for 15 seconds each;
`FUZZ_SECONDS` lengthens a run.

## Troubleshooting

- The stream goes down and comes back by itself every so often. A
  `reconnect` line with `reason=stream_idle` means the camera stopped sending
  for 10 s; the service retries with backoff and resumes when the camera is
  back. The tested camera's link does this about every half hour.
- FFmpeg prints `non monotonically increasing dts to muxer` a few times a
  minute on this stream. It is a client heuristic: ffmpeg guesses an output
  frame rate that does not divide the camera's real cadence, so two frames
  can round to one output timestamp. No frame is lost; `-c:v copy`,
  `-fps_mode vfr` or `-enc_time_base demux` avoid it.
- A PTZ move does nothing. PTZ is offered only for cameras that log `ptz=1`
  in their `auth_ok` line, and the camera may ignore a move shorter than
  0.3 s. Use the default 500 ms hold or `ptz_step = on`.

## License

**GPL-2.0-only**. This project is not "or later". See [LICENSE](LICENSE).

The implementation is written from wire observations and the protocol notes in
this repository. It does not link to, translate, or vendor any prior V380
decoder implementation.
