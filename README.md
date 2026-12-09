# V380 Restreamer

A clean-room, pure C23 Linux service for V380 cameras over the local network.
It will authenticate directly to the camera on TCP 8800 and republish H.264
video and PCM A-law audio over RTSP, with optional ONVIF and PTZ, without using
the vendor cloud.

## Status

Planning. This repository currently contains the implementation plan and the
normative LAN protocol notes. Service code starts with milestone M0 in
`PLAN.md`.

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
- [CONTRIBUTING.md](CONTRIBUTING.md) - clean-room and coding rules

## License

**GPL-2.0-only**. This project is not "or later". See [LICENSE](LICENSE).

The implementation is written from wire observations and the protocol notes in
this repository. It does not link to, translate, or vendor any prior V380
decoder implementation.
