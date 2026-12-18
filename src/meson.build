v380_lib_sources = files(
  'assert.c',
  'audio.c',
  'auth.c',
  'config.c',
  'crypto.c',
  'digest.c',
  'frame.c',
  'log.c',
  'loop.c',
  'media_login.c',
  'net.c',
  'notify.c',
  'camera.c',
  'camera_login.c',
  'camera_media.c',
  'camera_ptz.c',
  'prelogin.c',
  'ptz.c',
  'service.c',
  'util.c',
)

subdir('rtsp')
subdir('http')

v380_lib = static_library(
  'v380',
  v380_lib_sources,
  include_directories: v380_inc,
  c_args: [v380_version_define],
  dependencies: [v380_threads, v380_crypto],
)

v380_restreamer_exe = executable(
  'v380-restreamer',
  'main.c',
  include_directories: v380_inc,
  c_args: [v380_version_define],
  link_with: v380_lib,
  dependencies: [v380_threads, v380_crypto],
  install: true,
)
