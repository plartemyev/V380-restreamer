foreach t : ['test_config', 'test_log', 'test_loop', 'test_crypto', 'test_digest', 'test_auth', 'test_net', 'test_camera', 'test_prelogin', 'test_media_login', 'test_frame', 'test_audio', 'test_util_helpers', 'test_rtp', 'test_sdp', 'test_rtsp_msg', 'test_rtsp', 'test_ptz', 'test_xml', 'test_onvif', 'test_http', 'test_notify']
  exe = executable(
    t,
    t + '.c',
    include_directories: v380_inc,
    link_with: v380_lib,
    dependencies: [v380_threads, v380_crypto],
  )
  test(t, exe, workdir: meson.current_build_dir(), suite: 'unit')
endforeach
