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
)

executable(
  'v380-restreamer',
  'main.c',
  include_directories: v380_inc,
  c_args: [v380_version_define],
  link_with: v380_lib,
  install: true,
)
