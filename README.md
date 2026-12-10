# V380 Restreamer

A clean-room, pure C23 Linux service for V380 cameras over the local network.
It will authenticate directly to the camera on TCP 8800 and republish H.264
video and PCM A-law audio over RTSP, with optional ONVIF and PTZ, without using
the vendor cloud.

## Status

Under development. Milestones **M0** through **M3** are implemented: config,
logging, the epoll reactor, authentication (cmd 1167/1168), prelogin (cmd
377/477), media login (cmd 301/401 with the optional 6-byte zero ack), the
cmd 303 stream start, and the frame layer. Each quality reaches STREAMING
against a mock camera; media bytes are assembled from 12-byte fragments,
stripped of the 16-byte media header, decrypted with AES-128-ECB over 64 of
every 80 bytes (one reused EVP context per stream), validated as H.264
Annex-B, and reduced to an SPS/PPS/keyframe cache for late RTSP clients.
Malformed fragments are dropped and resynchronized on the next header; a
clang libFuzzer harness in `tests/fuzz` covers the parser.

Next: M4 (RTSP H.264: SDP, TCP interleaved and UDP, RTP FU-A, keyframe
gating, multiple clients).
See `PLAN.md` for the milestone plan and section 16.1 for the coding rules.

## Planned capabilities

- Direct LAN operation, no cloud or Internet dependency
- SD 640x360 and HD 1280x720 streams at 20 fps
- Multiple cameras and parallel SD+HD streams
- RTSP (TCP interleaved and UDP), H.264 + PCMA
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
- [CONTRIBUTING.md](CONTRIBUTING.md) - clean-room and coding rules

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

The frame fuzzer is built when the compiler is clang (GCC has no libFuzzer
runtime) and runs as the `fuzz` suite for 15 seconds; `FUZZ_SECONDS` lengthens
the run, and CI uses a dedicated ten-minute job.

```bash
CC=clang meson setup build-clang
meson test -C build-clang --suite fuzz
```

## License

**GPL-2.0-only**. This project is not "or later". See [LICENSE](LICENSE).

The implementation is written from wire observations and the protocol notes in
this repository. It does not link to, translate, or vendor any prior V380
decoder implementation.
