# V380 Restreamer Roadmap and Open Questions

Status: version 1.1.0. Current design and coding rules are in
`ARCHITECTURE.md`; release history and acceptance logs are in `CHANGELOG.md`;
architecture decisions are in `docs/adr/`; wire protocol notes are in
`docs/PROTOCOL.md`; installation and operation are in
`docs/DEPLOYMENT.md` and `docs/CONFIGURATION.md`.

## 1. Goals and non-goals

### Goals

- Direct LAN operation against V380-series cameras (TCP 8800), no vendor cloud,
  no relay, no Internet dependency.
- One process serving multiple cameras and multiple stream qualities.
- RTSP output for H.264 video and G.711 A-law (PCMA) audio, suitable for
  Frigate, VLC, ffmpeg, and other standard clients. Audio is repacketised from
  the camera's 60 ms frames into standard 20 ms RTP packets.
- SD (640x360) and HD (1280x720) streams, including simultaneous SD+HD when the
  camera allows it.
- Reliable reconnect with bounded backoff; camera resets and network loss must
  not require a service restart.
- Bounded memory and CPU, explicit backpressure, no unbounded queues.
- Optional ONVIF device/media/PTZ endpoints for NVR integration.
- Strict configuration validation, no credentials on the command line, and
  systemd-friendly privilege separation.
- Clean-room C23 implementation, GPL-2.0-only.

### Non-goals for v1

- Vendor cloud/P2P/relay mode. The protocol notes in this repository cover the
  direct LAN path only.
- Translating or porting any existing V380 decoder implementation. Only the
  wire protocol and observed behavior are inputs.
- H.265/HEVC streams, transcoding, recording, AI analytics, or a full web UI.
- Audio decoding, resampling, or transcoding. v1 only repacketises the camera's
  PCMA stream; non-A-law audio variants are detected and dropped.
- Camera speaker/intercom output (app-to-camera audio). The app's speak packet
  shape and media key are captured in `docs/PROTOCOL.md` §8.5, but the uplink
  plaintext codec is unresolved and v1 is receive-only.
- White light, starlight/IR, and image-orientation controls. The 16-byte
  commands are documented in `docs/PROTOCOL.md` §9.1 but not exposed in v1.
- Snapshot/MJPEG endpoints. Producing JPEG requires an H.264 decoder/encoder and
  is deliberately outside a minimal C service; RTSP is the media interface.
- Full ONVIF conformance, WS-Discovery, WS-Security, or HTTPS/TLS termination.
- Windows/macOS support. Target is Linux/POSIX.
- Automatic port scanning or aggressive discovery. Cameras are fragile and
  fixed configuration is preferred.

---


## 20. Risks and mitigations

| Risk | Impact | Mitigation |
|---|---|---|
| Firmware variants differ in fields | Auth/media failure | Version/capability logging, conservative parser, mock scenarios, real-device acceptance |
| Password envelope variants | Auth failure | Spec test vectors, packet-capture validation, explicit error codes |
| Camera limits concurrent sessions | Parallel SD+HD fails | Per-stream reconnect/backoff, config to disable one quality, document limits |
| Media header/fragment variants | Garbled video | Strict parser, start-code validation, byte-wise resync, capture-driven tests |
| Audio frame variants (`0x1a` vs `0x16`, A-law vs ADPCM) | No/garbled audio | Detect by type, log unsupported, keep video; config hook for later codec |
| Audio/video clock disagreement | A/V drift | Both tracks take their timestamps from the camera's one capture clock (section 11.4) |
| Capture clock unusable (steps, stands still, wrong rate) | Judder, wrong A/V, held frames | Anchor corrected on steps, pulled down or re-anchored against the service clock, abandoned after eight bad intervals |
| Jittery link (WiFi) | Judder in live view and recordings | Capture-clock timestamps: delivery jitter stays out of the stream (sd 24-34 ms as delivered, 5-6 ms on the wire out) |
| cmd 301 selector assumed to gate audio | Cannot get video-only from the camera | Tested `0`/`0x1000`/`0x1001`: all stream audio; drop type `0x1a` locally for `audio = off` |
| H.265 cameras | No video | Detect and log unsupported; H.265 in a later milestone |
| PTZ model differences | PTZ no-op/failure | Capability-driven ONVIF advertisement, conservative tests |
| RTSP client quirks | No playback | Test ffmpeg/VLC/Frigate; TCP interleaved and UDP; standard SDP |
| C23 toolchain availability | Build friction | Require GCC 14+/Clang 18+; CI matrix; document packages |
| libcrypto API changes | Build/runtime | Pin OpenSSL 3.x; use stable EVP APIs |
| No TLS; optional Digest auth off by default | LAN exposure | Loopback default bind, HTTP Host guard, firewall/WireGuard; enable `auth_password_file` |
| Clean-room provenance | Legal | Protocol-only inputs, review, attestations, no copied code |

Open questions to resolve before M9 (real-camera acceptance):

- Exact password envelope across firmware versions; add more device captures.
- Frame cadence against the negotiated frame rate: resolved 2026-12-14 on the
  tested camera, which negotiates 20 fps and captures at 15; timestamps follow
  its capture clock (section 11.4). Open: the rate by day, and the capture
  clock of other firmware (a clock that cannot be used falls back to the
  service clock and is logged).
- Lip sync is what the camera stamps (sd 17.5 ms between adjacent audio and
  video frames, the same on SD and HD); a physical sync test, a clap in
  view, has not been made.
- Whether all models use the 16-byte media header and the 64/80 video pattern.
- Audio on the tested v31 firmware is confirmed: type `0x1a`, PCMA 8 kHz mono,
  60 ms/480-byte frames, contiguous AES-128-ECB, shared epoch-ms timestamp.
  cmd 301 offset 22 does not gate audio (`0`, `0x1000`, `0x1001` all identical
  on 2026-12-11); what it actually controls, if anything, is unknown.
  Remaining: whether other firmware uses `0x16`/ADPCM, and whether the frame
  size is always 60 ms across models.
- Whether audio is always A-law when the resp401 audio frequency code is 0; add
  a second model capture.
- Uplink speak: the encrypted 256-byte payload's plaintext codec is unresolved;
  a future intercom implementation needs a controlled decode test and a
  speaker-capability check per model.
- Light/starlight support is model-dependent; `0xc5` is the night-vision /
  starlight command on the tested unit, but other models may map it differently.
  Add a capability probe before exposing any control.
- Meaning of the optional `0x21` sound/audio-enable and `0x5b` frames on
  multi-lens or newer firmware.
- Camera maximum parallel sessions and long-term behavior, including audio.
- PTZ zoom support and command mapping for other models.
- Whether `--channel`/multi-lens uses a different LAN command; v1 targets one
  channel.
- RTSP authentication requirements for the deployment.
- Snapshot support via libavcodec in a future major version.

---



## Roadmap after v1.0

The `v1.0.0` gate (milestone M9, recorded in `CHANGELOG.md`) is closed: the
one-hour real-camera run and the unattended 24-hour mock soak both passed on
the v1.0 build.

Later:

- White light, starlight/IR and image-orientation commands (captured in
  `docs/PROTOCOL.md`, not exposed yet).
- PTZ zoom and diagonal moves, where the camera supports them.
- H.265 and multi-lens cameras.
- Revisit the standalone RTSP server vs a v2 source adapter feeding
  mediamtx/go2rtc (decision record: `docs/adr/0001-standalone-server.md`).

Not planned: vendor cloud or P2P, transcoding, recording, snapshots or MJPEG,
a web UI, full ONVIF conformance.
