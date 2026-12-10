# Fixture plan

The self-test scans this directory against the tables of its own section
16.1, read exactly as the gate reads PLAN.md. A line marked `// Xn` must be
reported for rule n (`X0` is a stale row).

### 16.1 Power-of-Ten coding rules

| Directive | Location | Justification |
|---|---|---|
| `#if` | `allowed.h` | fixture row: one listed conditional |

| Function | Location | Justification |
|---|---|---|
| `startup_alloc` | `allowed.c` | fixture row: one listed allocating function |

| Object | Location | Justification |
|---|---|---|
| `g_state` | `allowed.c` | fixture row: one listed mutable object |
| `g_gone` | `allowed.c` | a stale row: nothing declares it anymore // X0
