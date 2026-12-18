# ADR 0002: Callback sinks and read-only camera views

- Status: accepted
- Date: 2026-12-19
- Context: issues #31 and #32

## Context

The service singleton owned cameras, RTSP and HTTP; camera, RTSP and ONVIF
called `v380_service_*` functions that reached back into the singleton, and
units tests used service stubs while the service carried test-only `started`
branches. RTSP, HTTP and ONVIF also read `v380_camera` / `v380_camera_stream`
internals directly.

## Decision

The owner (the service, or a test/fuzz harness) passes small callback tables
into the modules:

- `v380_camera_sink` (`publish_frame`, `publish_audio`, `stream_down`),
- `v380_rtsp_sink` (`stream_demand`, `stream_touch`),
- `v380_onvif_ptz_sink` (`move`, `stop`).

The tables are the only function-pointer fields in service code and are listed
field by field in the `callbacks` table of `tests/rules/exceptions.toml`.
Modules no longer include `service.h`; the service wires static callbacks and
remains the single composition root and dispatcher. Tests and fuzz harnesses
provide no-op or recording sinks, and the test-only `started` branches are
gone.

RTSP, HTTP and ONVIF read camera state through camera-owned read-only views:
`v380_camera_name()`, `v380_camera_info_get()` and `v380_stream_info_get()`.
The getters return value snapshots (including the H.264 cache and stream
counters) and compute the shared SDP/ONVIF audio-offer predicate once.

## Consequences

- Header dependencies are acyclic and module boundaries are explicit.
- The rule gate permits function pointers only in the reviewed callback
  fields; a new callback field needs an exceptions row with justification.
- Snapshot getters cost a small fixed copy per call on the metrics/ONVIF/SDP
  paths and per published keyframe; no allocation is involved.
