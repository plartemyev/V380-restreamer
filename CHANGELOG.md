# Changelog

## 1.1.0 (current)

Post-review hardening and maintenance:

- IPv6 and dual-stack listeners, `SIGHUP` in-place configuration reload,
  systemd `sd_notify` readiness and watchdog ping, and tightened systemd
  hardening with a `sysusers.d` entry.
- Optional RTSP/HTTP/ONVIF Digest authentication (shared credentials) and a
  loopback default bind with HTTP `Host` validation; ONVIF actions are bound
  to their endpoint and early HTTP/RTSP error responses drain unread input.
- Bounded idle client slots, non-blocking rate-limited logging, serialized
  media writes, bounded PTZ stop handling, NAL-flood rejection, and
  fuzz/state-machine harnesses for RTSP server, camera responses and camera
  state (nine fuzzers total).
- Module split and decoupling: camera split into login/media/PTZ files, RTSP
  split into session/queue/fan-out/transport files; camera/RTSP/ONVIF use
  read-only camera views and callback sinks instead of a global service
  dependency (ADRs 0002 and 0003).
- Power-of-Ten assertions restricted to invariants, input validation on
  ordinary error codes, simplified casts and constants, and rule exceptions
  moved to `tests/rules/exceptions.toml` (ADR 0003).
- CI coverage job with `gcovr`, 80% line floor and per-area floors for
  protocol/crypto/RTSP, parsers and the camera state machine.

## 1.0.0 - Implementation history and acceptance logs

## 19. Milestones and acceptance criteria

### M0 - Repository and skeleton

- Meson project, `main`, config parser, logging, event loop skeleton, `--check`,
  `--version`, CI, license headers.
- Exit: builds with `-Werror` (zero warnings); config tests pass; static
  analysis clean (rule 10); no camera code.

### M1 - Authentication

- Cmd 1167/1168, password envelope, capability decode, result classification,
  connect/timeout/backoff.
- Mock camera auth scenarios; unit vectors.
- Exit: mock success and all error codes; no secrets logged.

### M2 - Prelogin and media login

- 377/477 separate connection; 301/401; optional 6-byte ack; 303; state machine.
- Mock camera full handshake; partial reads; missing prelogin behavior.
- Exit: service reaches `STREAMING` against mock; reconnect works.

### M3 - Frames and decryption

- 12-byte parser, assembly, 16-byte header skip, AES 64/80 decrypt, H.264
  validation, SPS/PPS/keyframe cache.
- Exit: synthetic frames decrypt to valid Annex-B; malformed input rejected;
  ASan clean.

### M4 - RTSP H.264

- RTSP listener, SDP, TCP interleaved and UDP, RTP FU-A, keyframe gating,
  multiple clients, keepalive.
- Exit: ffprobe/VLC play mock stream; two clients; teardown clean.
- Done. The mock camera serves a synthetic, decodable 160x90 H.264 clip
  (`tests/mock/mock_clip.h`) with a non-zero media header. Verified with
  ffprobe and ffmpeg (the optional `rtsp-ffprobe` test decodes two seconds
  over both transports with strict error detection), with VLC 3.0 over
  TCP and UDP (headless decode and remux; the optional `rtsp-vlc` test
  repeats it and fails on any request the service rejects), with two
  clients where one
  leaves early, and with 70 s ffmpeg and VLC sessions that outlive the
  60 s session timeout. Testing with real players found two defects the
  in-tree client had missed: a NUL check that rejected a request sharing
  a read with a binary RTCP frame, and a sender-report timer that was
  never armed after PLAY.

### M5 - Audio

- Type-`0x1a` parsing, 16-byte media header, contiguous AES-128-ECB, A-law
  validation, 20 ms repacketization, PCMA RTP payload 8, SDP audio track,
  shared publish-clock timestamps, `audio = on|off`.
- Exit: `ffprobe` shows H.264 + PCMA 8 kHz mono; audio plays in ffmpeg/VLC and
  stays aligned with video; `audio = off` produces a valid video-only stream by
  dropping type-`0x1a` locally; malformed/`0x16` audio drops without affecting
  video; ASan clean.
- Done. The mock camera serves 60 ms type-`0x1a` G.711 A-law frames (400 Hz
  tone by default, plus `silence`, `malformed`, `legacy` `0x16`, `stop`, and
  `none` variants) on a monotonic 10 ms tick alongside the 20 fps H.264 clip,
  verifies the `0x1000` cmd 301 selector, and sets cmd 401 audio bits to 16.
  Verified with unit tests (`test_audio`, two-track TCP/UDP/queue/timeline
  cases in `test_rtsp`, plus `test_frame`, `test_rtp`, `test_sdp`,
  `test_config`, `test_crypto`), the in-tree `rtsp_probe` across all mock
  audio variants and `audio = off`, `ffprobe`/`ffmpeg` (recognition, strict
  decode, and 3 s Matroska A/V alignment over TCP and UDP), VLC 3.0 remuxing
  both tracks into Matroska over TCP and UDP, `fuzz_audio` under Clang
  libFuzzer+ASan, valgrind, cppcheck, clang-tidy, and the coding-rules gate.

### M6 - Multi-camera and parallel streams

- Config multiple cameras, SD/HD sessions, on-demand/always, backpressure,
  stats, reconnect.
- Exit: 2 cameras x SD+HD against mock; slow client does not affect others;
  24 h mock soak passes.
- Implemented (the unattended 24 h soak passed on 2026-12-15/16).
  `stream_mode = on_demand`
  leaves configured streams `IDLE` until an RTSP `DESCRIBE`/`SETUP` arrives
  and returns them to `IDLE` after a 5 s linger grace period once demand
  drops to zero; `stream_mode = always` connects every configured stream at
  startup. Cumulative per-stream and RTSP server counters survive reconnects
  and idle cycles and are logged every 30 s and at clean shutdown. TCP
  interleaved flushing tracks frame boundaries (`q_frame_end`) so partial
  writes and `v380_rtsp_stream_down` never splice control responses or audio
  into an in-flight video `$` frame. The mock camera serves concurrent
  connections (`stream:0` continuous and `heavy:0` ~1.3 MiB/s filler modes);
  verified with new unit tests (`test_camera`, `test_rtsp`, `test_config`),
  `multicam-mock` (2 cameras x SD+HD parallel streaming, `on_demand`
  lifecycle, slow-client backpressure isolation under heavy load, and
  mid-stream camera restart/reconnect isolation), a smoke run and the
  unattended 24 h run of the 4-camera x SD+HD x 8-client
  `tests/integration/soak_mock.sh` harness (2026-12-15/16, on the deployment
  host, on this build: SOAK PASS at the full 86400 s, RSS flat at 29184 KiB
  from hour four with peak 47 fds equal to the baseline, 8 client workers
  x 4250-4254 cycles - about 34000 sessions - with zero failures, zero
  mock protocol violations, a clean SIGTERM exit, and no secret material
  in the log).

### M7 - HTTP/ONVIF/PTZ

- HTTP server, health/metrics, XML tokenizer, ONVIF device/media/PTZ, PTZ queue,
  audio source/encoder configurations.
- Exit: ONVIF GetProfiles/GetStreamUri and audio configurations; PCMA track
  matches the SDP; ContinuousMove/Stop reaches mock; malformed XML rejected;
  PTZ rate limit.
- Done. Implemented the nonblocking HTTP/1.1 listener (`src/http/http.c`)
  serving `/healthz`, `/readyz` (503 while idle, 200 when any stream is
  streaming), Prometheus `/metrics` (camera names only, never device IDs), and
  `/onvif/{device,media,ptz}_service`; the bounded zero-allocation iterative
  XML tokenizer (`src/http/xml.c`, depth 32, name 128, attrs 16, text 4 KiB,
  DTD/ENTITY and unknown-entity rejection); ONVIF SOAP 1.2 Device, Media, and
  PTZ services (`src/http/onvif.c`) with G711/PCMA audio configurations kept
  consistent with SDP and PTZ advertisement gated on cmd 1168 capability byte
  67; and the 16-byte wire PTZ framer, depth-8 queue, 5 cmd/s sliding-window
  rate limiter, and 500 ms auto-stop timer (`src/ptz.c`, `src/camera.c`).
  Verified with `test_ptz`, `test_xml`, `test_onvif`, `test_http`,
  `http-onvif-mock` against `mock_camera` (including 16-byte PTZ wire checks,
  auto-stop, rate limit 429, `MOCK_NO_PTZ=1` capability gating, SDP/ONVIF audio
  parity via `rtsp_probe`, DTD/XXE rejection, and chunked 501), `fuzz_xml` and
  `fuzz_http` under Clang libFuzzer+ASan, ASan/UBSan, valgrind, cppcheck,
  clang-tidy, and the Power-of-Ten coding-rules gate.

### M8 - Hardening and packaging

- Fuzzers, clang-tidy/scan-build, systemd unit, config example, man page,
  security docs, install rules.
- Exit: no sanitizer/fuzz findings in CI; systemd sandbox starts; docs complete.
- Done. Added the in-memory `v380_config_parse_mem()` entry point and
  `fuzz_config` harness (`tests/fuzz/fuzz_config.c` + `corpus_config/`),
  completing all six libFuzzer harnesses (`frame`, `audio`, `rtsp`, `xml`,
  `http`, `config`) in Meson and CI; added
  `packaging/systemd/v380-restreamer.service`, `man/v380-restreamer.1`,
  `meson.options`, and Meson install rules (binary, man page, example config,
  and systemd unit with staged install check in CI); published `SECURITY.md`
  and `docs/DEPLOYMENT.md`. Verified `groff -man -ww` (zero warnings), staged
  `DESTDIR` install, `systemd-analyze verify`, live execution inside a
  `systemd-run --user` sandbox with the unit's hardening directives,
  `scan-build`, `gcov` coverage, `cppcheck`, `clang-tidy`, Power-of-Ten
  `rules`, Valgrind, ASan/UBSan, GCC, and Clang (+ all 6 fuzzers).

### M9 - Real-camera acceptance and v1.0

- Short real-camera tests, reconnect, parallel, audio on/off, PTZ and
  light/IR controls if supported.
- Timestamp decision (2026-12-14, measured on the real camera): RTP
  timestamps are the camera's capture clock, anchored on the service clock
  and guarded (section 11.4). The frame grid that M9 preferred on 2026-12-11
  is dropped: the camera negotiates 20 fps and captures at 15, its audio
  stamps jitter by up to a frame, and a grid needs the true rate. Over four
  minutes on SD and HD, captured passively at the service's NIC: 15.0 fps
  by the camera's own stamps, 16.7 audio frames per second, zero TCP
  retransmissions, capture intervals sd 5-6 ms against 24-34 ms as
  delivered; replayed through the policy, zero guard activity and audio
  99.97% contiguous. Deployed, the interval sd on the wire went from 23.8
  to 5.2 ms (SD) and from 34.4 to 4.1 ms (HD). The same measurement showed
  the sender reports moving FFmpeg's timestamps at every report (section
  11.4); a report names one instant now.
- Verified on the real camera on 2026-12-14/15: `audio = off` on SD and on
  HD (SDP and ONVIF profile video-only, a one-minute video-only recording
  each, the camera still sending audio that the service discards, 1179
  frames in a minute on SD; a third session next to the two production ones
  disturbed neither); the capture clock on the wire (section 11.4); no
  FFmpeg `non monotonically increasing dts to muxer` in two minutes on
  either stream, against about 140 before; and recovery from two of the
  camera's link drops without a restart.
- The 1 h session on this build (2026-12-15, the production deployment,
  SD and HD recorded in parallel with the NVR attached and the 24 h mock
  soak running on the same machine): one camera outage mid-hour rode
  through on the bounded backoff (`stream_idle`, then `connect_timeout`
  steps 1.1 to 35 s) with both streams re-authenticated and resumed
  without a capture-clock re-anchor - one sender-report mapping run per
  track across the whole hour, mapping spread at most 1.75 ms, drift
  against NTP at most 0.5 ms per hour. Resumption cost four sub-ms
  pull-downs on HD and one audio RTP packet of 533k
  (`rtsp_audio_dropped=1`, the documented pull-down rule). Video
  intervals stayed on the camera's 5 ms capture lattice (0.002% off on
  SD, 0.008% on HD, both at the resync edges), audio stamps contiguous
  99.999%, and the recordings hold A/V durations within 60 ms over 56
  minutes with zero FFmpeg dts errors (the known first-packet NOPTS
  warning once per segment). The video stamps' phase ran 1.69 ms per s
  against audio's between reconnects - the camera's 5 ms stamp grid
  quantization bias, invisible to clients because the sender reports pin
  both tracks to NTP. Service RSS flat at 16.9 MiB for the hour
  (13-17 fds, one thread), zero malformed frames, zero bad requests, no
  leaks.
- The unattended 24 h mock soak (2026-12-15/16, on the deployment host, in
  parallel with the 1 h acceptance run): SOAK PASS at the full 86400 s
  (section 19, M6). The last M9 gate is closed.
- Exit: 1 h session stable with H.264 + PCMA and aligned A/V; audio-disabled
  mode works; reconnect after camera reset; no leaks; tag `v1.0.0`.

---


## 22. Definition of done for v1.0

- GPL-2.0-only license and SPDX headers on every source file.
- Clean-room provenance documented; no copied/translated prior code.
- Power-of-Ten rules (§16.1) hold across service code, verified in review
  and by the `coding-rules` gate in CI.
- 4 cameras x SD+HD supported; 8 RTSP clients; 24 h mock soak; 1 h real camera.
- Auth, prelogin, media login, 303, frame assembly, media header, video 64/80
  decryption, H.264 RTSP, audio type `0x1a` contiguous decryption, PCMA 20 ms
  packetization, and A/V sync from the shared capture-clock timeline.
- Reconnect/backoff works through camera resets and network loss.
- ONVIF GetProfiles/GetStreamUri and PTZ ContinuousMove/Stop.
- No credentials in argv/logs; systemd sandbox; config validation.
- Tests: unit, integration, fuzz, sanitizers, valgrind, coverage target.
- Docs: README, PLAN, PROTOCOL, CONFIGURATION, DEPLOYMENT, CONTRIBUTING,
  SECURITY, man page.
- No cloud dependency; no Internet requirement for LAN operation.
- Tag `v1.0.0`; release notes.

---


