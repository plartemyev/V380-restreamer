# V380 Restreamer

A clean-room, pure C23 Linux service for V380 cameras on the local network. It
logs in to the camera directly on TCP 8800 and republishes H.264 video and
G.711 A-law (PCMA) audio over RTSP, with ONVIF and PTZ, without the vendor
cloud.

## Status

Version 1.1.0. Everything described below is implemented and covered by
the test gates.

Verified on a real camera (v31 firmware, HD 1280x720 and SD 640x360):

- A 21-hour run with SD and HD in parallel, on the builds before the
  capture-clock timestamps: the service dropped no frames, its memory use
  stayed flat, and it reconnected by itself after each of the camera's link
  drops (the tested camera drops about every half hour).
- ONVIF PTZ pan and tilt in all four directions, confirmed on captured frames.
- `audio = off` on SD and on HD: the SDP and the ONVIF profile carry video
  only, a one-minute recording holds the single video stream, and the camera
  goes on sending audio, which the service discards.
- Capture-clock timestamps, four minutes on each stream next to a passive
  capture of the camera: every video interval lies on the camera's 5 ms
  clock tick (interval sd 5.2 ms on SD and 4.1 ms on HD, against 23.8 ms and
  34.4 ms with arrival timestamps) and every audio frame starts 60 ms after
  the previous one. FFmpeg's `non monotonically increasing dts to muxer`
  went from about once a second to not once in two minutes on either stream.
- A one-hour run of this build (2026-12-15) with SD and HD recorded in
  parallel and the production NVR attached. A camera outage mid-hour rode
  through on the bounded backoff with the capture timeline intact; the
  recordings hold A/V within 60 ms over 56 minutes with zero FFmpeg dts
  errors; the service's memory stayed flat at 16.9 MiB and no frame was
  dropped.
- The 24-hour mock soak (2026-12-15/16), `tests/integration/soak_mock.sh`,
  unattended on this build: 4 cameras x SD+HD against 8 churning RTSP
  clients, about 34,000 sessions, RSS flat at 29 MiB from hour four, no
  file-descriptor growth, zero errors or protocol violations.

Not yet done on a real camera: a physical lip-sync check (a clap in view).

## What it does

**Camera sessions.** Every configured stream (SD, HD) holds three TCP
connections to the camera: a short authentication, a control channel kept open
with a heartbeat every 3 s, and the media connection, which also carries the
app's audio-enable command and PTZ frames. When the control or media
connection is lost, the stream reconnects with bounded exponential backoff.

**Media.** Video is decrypted where the firmware encrypts (AES-128-ECB over 64
of every 80 bytes), validated as H.264 Annex-B and published unchanged;
nothing is transcoded. Audio (G.711 A-law, 8 kHz mono) is repacketized into
20 ms RTP packets and shares the video clock. RTP timestamps are the
camera's own capture clock, so the link's delivery jitter stays out of the
stream, out of live view and out of recordings, and audio and video keep the
sync the camera gave them. A camera whose capture clock cannot be used is
stamped by the service clock instead and logs `capture_clock_unusable`.
Malformed or unsupported frames are dropped and the parser resynchronizes
without disturbing video. H.265 is detected and reported as unsupported.

**RTSP server.** Each stream is published at
`rtsp://<host>:<rtsp_port>/cam/<camera>/<sd|hd>` for TCP-interleaved and
unicast UDP clients, several clients per stream. Optional RTSP Digest
authentication is enabled by setting `auth_password_file` (and optionally
`auth_user`); without it, bind to a trusted interface, a VPN, or a firewall.
`bind` defaults to `127.0.0.1`; set it to a LAN/VPN address to serve other
hosts. Listeners accept IPv4 or IPv6 literals, and `::` listens dual-stack.

**HTTP and ONVIF.** `http_port` serves `/healthz`, `/readyz`, Prometheus
`/metrics` (camera names only, never device IDs) and ONVIF SOAP 1.2 Device,
Media and PTZ endpoints. PTZ is offered only for cameras that advertise it.
The HTTP listener is bound by `http_bind` (default `bind`), rejects foreign
`Host` headers, requires `application/soap+xml` for ONVIF, and supports
optional HTTP Digest authentication with the same credentials as RTSP.

**PTZ.** A move repeats the camera's direction frame at 10 Hz, as the official
app does, until the client stops it or its timeout expires. By default a move
lasts as long as the client asks (press and hold). With `ptz_step = on` for a
camera, every move is cut to one 300 ms step, about 32 px at 720p on the
tested camera, so one press is one small nudge.

**Operation.** Strict INI configuration with password files, rate-limited
non-blocking structured logs with counters every 30 s,
`stream_mode = on_demand` (a stream runs only while an RTSP client wants it)
or `always`, up to 16 cameras with two streams each, `SIGHUP` in-place
configuration reload, systemd `Type=notify` readiness with a watchdog ping,
a sandboxed systemd unit with a `sysusers.d` entry and a man page.

At start-up the service reserves virtual address space for the fixed data
structures: the shared RTSP chunk pool (64 MiB) plus an 8 MiB frame assembly
buffer for each configured stream. A fully populated 16-camera, two-stream
configuration therefore reserves about 320 MiB of virtual memory; fewer
streams reserve proportionally less. The pages are touched lazily, so resident
memory (RSS) is much smaller (about 17-30 MiB in testing). On a 512 MB device
or with `vm.overcommit_memory=2`, check that the overcommit policy allows this
reservation before starting the service.

**Code.** C23 on Linux/POSIX with OpenSSL libcrypto only; no FFmpeg or
GStreamer. No heap allocation after start-up, no recursion and bounded loops,
checked by the `rules` test suite where the source text allows.

## Roadmap

The `v1.0.0` gate (milestone M9 in `CHANGELOG.md`) is closed: the one-hour
real-camera run and the unattended 24-hour mock soak both passed on this
build.

See [PLAN.md](PLAN.md) for the roadmap, risks and open questions.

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

- [ARCHITECTURE.md](ARCHITECTURE.md) - current design, state machines, coding rules
- [PLAN.md](PLAN.md) - goals, roadmap, risks and open questions
- [CHANGELOG.md](CHANGELOG.md) - release history and acceptance logs
- [docs/adr/](docs/adr/) - architecture decision records
- [docs/PROTOCOL.md](docs/PROTOCOL.md) - clean-room LAN wire specification
- [docs/CONFIGURATION.md](docs/CONFIGURATION.md) - config format and CLI
- [docs/DEPLOYMENT.md](docs/DEPLOYMENT.md) - installation, systemd sandboxing, firewall, NVR setup
- [SECURITY.md](SECURITY.md) - threat model and private vulnerability reporting
- [CONTRIBUTING.md](CONTRIBUTING.md) - clean-room and coding rules
- [man/v380-restreamer.1](man/v380-restreamer.1) - manual page

## Building and testing

Requirements: Linux, GCC >= 14 or Clang >= 18, Meson >= 1.6, Ninja, and
OpenSSL `libcrypto` >= 3.0.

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
the Power-of-Ten rules of `ARCHITECTURE.md` section 16.1. CI runs the same suite with
`-Werror` in digest-pinned Arch Linux containers, a portable matrix on
Debian stable and Ubuntu 24.04 (x86_64 and arm64), a job that fuzzes each
parser and state-machine harness for ten minutes, and a gcovr coverage job
(80% line floor overall and per area for protocol/crypto/RTSP, parsers and
the camera state machine).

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
`fuzz_rtsp`, `fuzz_rtsp_server`, `fuzz_xml`, `fuzz_http`, `fuzz_config`,
`fuzz_camera` and `fuzz_camera_state` cover the frame, audio, RTSP parser
and server state machine, XML, HTTP, config and camera parsers/states. They
run for 15 seconds each; `FUZZ_SECONDS` lengthens a run.

## Troubleshooting

- The stream goes down and comes back by itself every so often. A
  `reconnect` line with `reason=stream_idle` means the camera stopped sending
  for 10 s; the service retries with backoff and resumes when the camera is
  back. The tested camera's link does this about every half hour.
- FFmpeg prints `non monotonically increasing dts to muxer`. Two causes,
  both gone on the tested camera: timestamps jittering faster than the
  output frame rate FFmpeg guesses (the stream now carries the camera's
  capture clock), and sender reports whose RTP timestamp did not match
  their NTP time (each report now names one instant). It returns only when
  a camera logs `capture_clock_unusable` and its stream is stamped on
  arrival instead. No frame is lost either way; `-c:v copy`, `-fps_mode
  vfr` or `-enc_time_base demux` avoid the message.
- `ffprobe` reports 20 fps and the stream has 15. The camera negotiates 20
  and captures at 15 (at night, on the tested unit). Timestamps follow the
  capture clock, so playback runs at the right speed.
- `capture_clock_unusable` in the log. The camera's media timestamps stepped
  backwards, stood still or jumped eight units in a row, so this stream is
  stamped by the service clock until it reconnects. Playback is then as
  jittery as the link. Please report the camera model and firmware.
- `timeline_adjusted ... reason=pull_down` in the log. A unit arrived more
  than 100 ms sooner after its capture than the first unit of the session
  did, so the timeline was brought down. Audio already sent stays, so audio
  frames that are more than one frame ahead of the capture timeline are
  skipped whole and counted in `rtsp_audio_dropped`; this also happens
  periodically on a camera whose audio frames arrive slightly faster than
  their nominal 60 ms duration and keeps audio from drifting ahead of video.
  Now and then is normal on a changing link; `reason=step` means the
  camera's clock was corrected and costs nothing.
- A PTZ move does nothing. PTZ is offered only for cameras that log `ptz=1`
  in their `auth_ok` line, and the camera may ignore a move shorter than
  0.3 s. Use the default 500 ms hold or `ptz_step = on`.

## License

**GPL-2.0-only**. This project is not "or later". See [LICENSE](LICENSE).

The implementation is written from wire observations and the protocol notes in
this repository. It does not link to, translate, or vendor any prior V380
decoder implementation.
