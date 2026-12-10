v380_lib_sources = files(
  'assert.c',
  'config.c',
  'log.c',
  'loop.c',
)

v380_lib = static_library(
  'v380',
  v380_lib_sources,
  include_directories: v380_inc,
  dependencies: v380_threads,
)

v380_restreamer_exe = executable(
  'v380-restreamer',
  'main.c',
  include_directories: v380_inc,
  c_args: [v380_version_define],
  link_with: v380_lib,
  dependencies: v380_threads,
  install: true,
)
