# ADR 0001: Keep the standalone RTSP/ONVIF server (v2 adapter deferred)

- Status: accepted
- Date: 2026-12-19
- Context: issue #30 (discussion from the read-only review of `3a30d51`)

## Context

Roughly 42% of the service is general-purpose streaming infrastructure
(RTSP/RTP/SDP and HTTP/ONVIF/XML), and most review bugs were in that code
(CSRF, pool fairness, slot exhaustion, TEARDOWN framing). The alternative
considered for v2 was to keep only the V380 source adapter and publish
H.264/PCMA to mediamtx or go2rtc, leaving fan-out, backpressure, auth, TLS,
IPv6, WebRTC/HLS and recording to that server.

## Decision

Keep the in-tree standalone RTSP/ONVIF server for v1.x. Digests auth, IPv6,
systemd hardening and the capture-clock RTP timeline are now implemented and
tested in this tree; no rewrite is in progress.

Revisit the adapter design for v2 if TLS, WebRTC/HLS, many-client fan-out or
recording become requirements that outweigh the cost of maintaining the
hand-written C parsers. At that point the existing V380 modules (camera,
frame, audio, crypto, auth, prelogin, media_login, PTZ) remain the adapter
core and publish RTSP ANNOUNCE/RECORD or a pipe to the external server; PTZ
stays a small ONVIF endpoint unless the external server can forward it.

## Consequences

- One binary with no runtime dependency on another media server; PTZ and the
  RTP capture-clock timeline stay under direct control.
- New streaming features still land in C and need tests, fuzzing and review.
- The V380-specific modules stay free of the streaming server through the
  read-only view and sink interfaces (ADR 0002), so an adapter remains a
  plausible future extraction rather than a rewrite.
