auth_mock_test = find_program('test_auth_mock.sh')
test(
  'auth-mock',
  auth_mock_test,
  args: [v380_restreamer_exe, mock_camera_exe],
  workdir: meson.current_build_dir(),
  timeout: 180,
)

handshake_mock_test = find_program('test_handshake_mock.sh')
test(
  'handshake-mock',
  handshake_mock_test,
  args: [v380_restreamer_exe, mock_camera_exe],
  workdir: meson.current_build_dir(),
  timeout: 180,
)
