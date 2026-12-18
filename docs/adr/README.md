# Architecture Decision Records

- [ADR 0001](0001-standalone-server.md): keep the standalone RTSP/ONVIF server
  in v1; revisit a source-adapter feeding mediamtx/go2rtc for v2.
- [ADR 0002](0002-callback-sinks-and-camera-views.md): callback sink tables and
  read-only camera views instead of cross-module service globals.
- [ADR 0003](0003-power-of-ten-rule-revisions.md): invariant-only assertions,
  plain `mem*` statements, callback-table exception, and the module split.
