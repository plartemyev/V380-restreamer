# V380 Restreamer: notes for coding agents

Project-specific findings. The cross-cutting rules are in the user's global
`AGENTS.md`; read `README.md`, `CONTRIBUTING.md` and `ARCHITECTURE.md`
section 16.1 first.

## Builds and gates

- Build directories: `build` (GCC), `build-clang` (`CC=clang`; also builds
  the libFuzzer harnesses), `build-asan` (`--buildtype=debug
  -Db_sanitize=address,undefined`). They are gitignored, and one directory
  serves one compiler.
- A full gate pass is `meson test` in all three, then
  `meson test -C build --setup=valgrind --suite=unit`,
  `cppcheck --enable=warning,performance,portability --error-exitcode=2
  --inline-suppr --suppress=missingIncludeSystem -Iinclude src`, and
  `clang-tidy -p build src/*.c src/*/*.c`.
- In a non-login shell export
  `DEBUGINFOD_URLS=https://debuginfod.archlinux.org` first: valgrind needs
  the debuginfo of Arch's stripped `ld.so`.
- `meson test --suite rules` is the Power-of-Ten gate. Its exceptions are
  the tables of `tests/rules/exceptions.toml`: add a row with a justification
  rather than touching the checker, and extend `tests/rules/fixtures` when a
  check changes.
- Binding the default RTSP port 8554 failed with EADDRINUSE during M4
  testing, and nothing listens on it at other times: do not rely on it. The
  tests never bind it; each one takes a free port from
  `rtsp_probe --free-port`. Do the same in a manual run.

## Helper processes

- The mock camera (`tests/mock/mock_camera`) serves concurrent connections
  (parallel SD+HD and multi-camera). In `stream[:<frames>]` mode it paces
  20 fps H.264 (every 5th 10 ms tick) and 60 ms type-`0x1a` A-law audio
  (every 6th tick), with `stream:0` streaming continuously until closed or
  `SIGTERM`; `heavy[:<frames>]` appends valid H.264 Filler Data NALs (~64 KiB
  per frame, ~1.3 MiB/s) for backpressure testing. An optional 4th argument
  selects `tone` (default), `silence`, `malformed`, `legacy` (`0x16`), `stop`,
  or `none`. Record the PIDs of the mock, the service and any player; `wait`
  only on a PID that was told to exit. A bare `wait` after starting the mock
  hangs the call until its timeout.
- Stop leftovers with `kill <pid>` or `pkill -x <exact-name>`: they never
  exit on their own while streaming.
- VLC's MPEG-TS muxer (`mux=ts`) drops G.711 A-law (`pcm_alaw`); remux to
  Matroska (`mux=mkv`) when testing both H.264 and PCMA with `cvlc`.
- The integration scripts export `MOCK_PASSWORD`; when set, the mock camera
  decrypts the cmd 1167 password envelope and prints `badpassword` on a
  mismatch. Manual mock runs without the variable only check the layout.
  Exporting `MOCK_NO_PTZ=1` clears the cmd 1168 PTZ capability bytes for
  testing non-PTZ capability gating; in `stream`/`heavy` modes the mock also
  reads incoming 16-byte PTZ command frames and prints `ptz <cmd>` or `badptz`.
  After a 477 response the mock keeps the prelogin connection open as the
  control channel, printing `ctrl_hb` or `badctrl` on each 16-byte frame;
  `ctrlclose` closes it shortly after 477 for reconnect testing. In
  `stream`/`heavy` modes the mock also prints `audio_cmd on|off` for the
  sound/audio-enable command that follows cmd 303.

## Real-camera acceptance runs

- Private host, network, deployment, and run-kit details are kept in the
  gitignored `AGENTS.local.md`. Never commit real hosts, IPs, deployment
  paths, or capture data; keep the camera-fragility rules of
  `CONTRIBUTING.md` and `docs/PROTOCOL.md` section 12.

## RTP timeline

- `v380_rtp_timeline` (src/rtsp/rtp.c) places every unit by the
  media-header stamp it is handed (`capture_ms` on the publish calls). The
  unit tests stamp units with the wall clock (`capture_ms()` in
  test_rtsp.c). A burst of video units inside one millisecond repeats a
  stamp, which the timeline reads as a stuck capture clock: after eight in
  a row it stamps the stream on the publish clock for that server
  instance. Publish bursts with distinct stamps when a test must stay on
  the capture clock.
- A sender report's RTP timestamp is the track's clock when it was built,
  the same instant as its NTP time, not the timestamp of the last packet.

## Intentional state

- `v380_camera_stream::session` (the cmd 1168 session) is intentionally
  stored and zeroized but not read in v1: it is reserved for later
  PTZ/ONVIF uplink stages. Do not remove it as dead state; see the comment
  in `include/v380/camera.h` and ARCHITECTURE.md section 6.1.

## Documents

- ARCHITECTURE.md contains box-drawing diagrams. The `edit` tool cannot
  match those glyphs: rewrite such regions by line index (see the
  `opencode-harness` skill), then check `git diff --stat` for an accidental
  whole-file change.
- `tests/rules/exceptions.toml` is machine-read by the gate: keep its rows
  valid (key, location, justification; optional count), and keep the
  `callbacks` rows in sync with the sink tables.
