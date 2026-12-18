# ADR 0003: Power-of-Ten rule revisions and the module split

- Status: accepted
- Date: 2026-12-19
- Context: issues #28, #33, #35, #36, #39, #40

## Decision

- **Rule 5 (assertions):** `V380_ASSERT` is for program invariants only.
  External input validation uses ordinary error returns; module-boundary
  functions validate parameters with explicit errors; static helpers in one
  file rely on their caller's contract instead of repeating NULL checks.
  The former "at least two assertions per function" average was removed
  because it produced defensive noise; the gate no longer computes it.
  Fuzz builds compile with `-DV380_ASSERT_ABORT` so an invariant violation
  aborts.
- **Rule 7 (return values):** plain `memcpy`, `memmove` and `memset` call
  statements are allowed; their pointer result is conventionally ignored.
  Other deliberate ignores stay `(void)`-cast with a comment where needed.
  Size constants carry their `size_t` type once in the `#define` instead of
  being cast at every use.
- **Rule 9 (pointers and dispatch):** function pointers are allowed only in
  the reviewed module callback sink tables (ADR 0002); the loop dispatch stays
  a single static call over a closed enum.
- **Rule exceptions:** moved out of `PLAN.md` into
  `tests/rules/exceptions.toml` (`directives`, `allocation`, `objects`,
  `callbacks`), so editing prose cannot break the gate and stale rows still
  fail.
- **Module split:** `src/camera.c` is split into `camera.c`,
  `camera_login.c`, `camera_media.c` and `camera_ptz.c`; `src/rtsp/rtsp.c`
  into `rtsp.c`, `rtsp_session.c`, `rtsp_queue.c`, `rtsp_fanout.c` and
  `rtsp_transport.c`. Shared internal declarations live in
  `camera_internal.h` and `rtsp/rtsp_internal.h`.

## Consequences

- The gate allows less implicit exception surface; every rule change is
  recorded in `ARCHITECTURE.md` section 16.1 and in the exceptions file.
- Coverage moved into CI with a gcovr job and per-area line floors, and
  `fuzz_http` now drives complete requests through the loopback HTTP handler.
