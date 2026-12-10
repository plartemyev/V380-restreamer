foreach t : ['test_config', 'test_log', 'test_loop']
  exe = executable(
    t,
    t + '.c',
    include_directories: v380_inc,
    link_with: v380_lib,
    dependencies: v380_threads,
  )
  test(t, exe, workdir: meson.current_build_dir())
endforeach
