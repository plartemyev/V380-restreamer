# SPDX-License-Identifier: GPL-2.0-only
# libFuzzer frame harness (PLAN.md sections 16 and 17). clang-only: the
# service sources are compiled into the harness with fuzzer+ASan
# instrumentation so parser overflows are caught in the instrumented code.
fuzz_cc = meson.get_compiler('c')
if fuzz_cc.get_id() == 'clang'
  fuzz_sanitize = ['-fsanitize=fuzzer,address', '-fno-omit-frame-pointer']
  fuzz_frame_exe = executable(
    'fuzz_frame',
    v380_lib_sources + files('fuzz_frame.c'),
    include_directories: v380_inc,
    c_args: fuzz_sanitize,
    link_args: fuzz_sanitize,
    dependencies: [v380_threads, v380_crypto],
  )
  fuzz_runner = find_program('run_fuzz.sh')
  test(
    'fuzz-frame',
    fuzz_runner,
    args: [fuzz_frame_exe, meson.current_source_dir() / 'corpus'],
    workdir: meson.current_build_dir(),
    timeout: 180,
    suite: 'fuzz',
  )
endif
