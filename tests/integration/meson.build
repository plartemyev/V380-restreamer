auth_mock_test = find_program('test_auth_mock.sh')
handshake_mock_test = find_program('test_handshake_mock.sh')
rtsp_mock_test = find_program('test_rtsp_mock.sh')
multicam_mock_test = find_program('test_multicam_mock.sh')
http_onvif_mock_test = find_program('test_http_onvif_mock.sh')
auth_services_mock_test = find_program('test_auth_services_mock.sh')
reload_mock_test = find_program('test_reload_mock.sh')
ipv6_mock_test = find_program('test_ipv6_mock.sh')

# In-tree RTSP test client (PLAN.md section 17). It checks the RTP a
# session receives and doubles as the free-port helper that lets every
# test bind the service's listener to a private loopback port, so the
# integration tests can run in parallel.
rtsp_probe_exe = executable(
  'rtsp_probe',
  'rtsp_probe.c',
  include_directories: v380_inc,
)

# Built executables reach a test as bare names relative to its workdir;
# the probe is passed by full path because the scripts also run it as a
# command ($probe --free-port), not only as an argument to pass on.
integration_args = [
  v380_restreamer_exe,
  mock_camera_exe,
  rtsp_probe_exe.full_path(),
]

foreach t : [
  ['auth-mock', auth_mock_test],
  ['handshake-mock', handshake_mock_test],
  ['rtsp-mock', rtsp_mock_test],
  ['multicam-mock', multicam_mock_test],
  ['http-onvif-mock', http_onvif_mock_test],
  ['auth-services-mock', auth_services_mock_test],
  ['reload-mock', reload_mock_test],
  ['ipv6-mock', ipv6_mock_test],
]
  test(
    t[0],
    t[1],
    args: integration_args,
    depends: rtsp_probe_exe,
    workdir: meson.current_build_dir(),
    timeout: 180,
  )
endforeach

# M4 acceptance ("ffprobe/VLC play the mock stream") wherever the players
# exist. They are external, optional tools (PLAN.md section 3), so CI does
# not require them; a host runs them when the binaries are found. The VLC
# test is the only one whose client (live555) sends RTCP receiver reports
# behind its requests on the control connection.
ffprobe = find_program('ffprobe', required: false)
cvlc = find_program('cvlc', required: false)
if ffprobe.found()
  ffprobe_test = find_program('test_rtsp_ffprobe.sh')
  test(
    'rtsp-ffprobe',
    ffprobe_test,
    args: integration_args + [ffprobe],
    depends: rtsp_probe_exe,
    workdir: meson.current_build_dir(),
    timeout: 120,
  )
endif
if cvlc.found()
  vlc_test = find_program('test_rtsp_vlc.sh')
  vlc_args = integration_args + [cvlc]
  if ffprobe.found()
    vlc_args += [ffprobe]
  endif
  test(
    'rtsp-vlc',
    vlc_test,
    args: vlc_args,
    depends: rtsp_probe_exe,
    workdir: meson.current_build_dir(),
    timeout: 240,
  )
endif
