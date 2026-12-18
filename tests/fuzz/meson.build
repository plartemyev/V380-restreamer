# SPDX-License-Identifier: GPL-2.0-only
# libFuzzer harnesses (PLAN.md sections 16 and 17): one per text/byte
# parser or state machine, each with its own seed corpus. clang-only: the
# service sources are compiled into the harness with fuzzer+ASan
# instrumentation so parser overflows are caught in the instrumented code.
fuzz_cc = meson.get_compiler('c')
if fuzz_cc.get_id() == 'clang'
  fuzz_sanitize = ['-fsanitize=fuzzer,address,undefined',
                   '-fno-sanitize-recover=all', '-fno-omit-frame-pointer']
  fuzz_runner = find_program('run_fuzz.sh')

  foreach harness : ['frame', 'audio', 'rtsp', 'rtsp_server', 'xml', 'http', 'config', 'camera', 'camera_state']
    fuzz_exe = executable(
      'fuzz_' + harness,
      v380_lib_sources + files('fuzz_' + harness + '.c'),
      include_directories: v380_inc,
      c_args: fuzz_sanitize + [v380_version_define, '-DV380_ASSERT_ABORT'],
      link_args: fuzz_sanitize,
      dependencies: [v380_threads, v380_crypto],
    )
    # The timeout must exceed FUZZ_SECONDS: a run lasts fifteen seconds by
    # default and CI fuzzes each parser for ten minutes, so the limit is
    # generous enough for either instead of cutting the long run off.
    test(
      'fuzz-' + harness,
      fuzz_runner,
      args: [fuzz_exe, meson.current_source_dir() / ('corpus_' + harness)],
      workdir: meson.current_build_dir(),
      timeout: 900,
      suite: 'fuzz',
    )
  endforeach
endif
