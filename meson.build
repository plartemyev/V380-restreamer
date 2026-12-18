project(
  'v380-restreamer',
  'c',
  version: '1.1.0',
  license: 'GPL-2.0-only',
  meson_version: '>= 1.6.0',
  default_options: [
    'c_std=c23',
    'buildtype=release',
    'warning_level=2', # -Wall -Wextra; the rest of the §16 set is added below
    'werror=false',
  ],
)

# Strict warning set per PLAN.md section 16; werror is opt-in (CI passes
# -Dwerror=true explicitly) so newer compilers do not break distribution
# builds. -Wvla and -Walloca make the rule 3 ban on variable-length arrays
# and alloca() a compiler error.
add_project_arguments(
  [
    '-D_POSIX_C_SOURCE=200809L',
    '-Wpedantic', '-Wconversion', '-Wshadow',
    '-Wformat=2', '-Wundef', '-Wcast-qual', '-Wwrite-strings',
    '-Wvla', '-Walloca',
  ],
  language: 'c',
)

v380_inc = include_directories('include')
v380_threads = dependency('threads') # pthread_sigmask(3) in the loop
# AES-128-ECB and random bytes via EVP only (PLAN.md section 9).
v380_crypto = dependency('libcrypto', version: '>=3.0')
v380_version_define = '-DV380_VERSION="@0@"'.format(meson.project_version())

# PLAN.md section 16: run the unit suite under valgrind when it is available;
# CI installs valgrind before configuring and runs
# `meson test --setup=valgrind --suite=unit`.
valgrind = find_program('valgrind', required: false)
if valgrind.found()
  add_test_setup(
    'valgrind',
    exe_wrapper: [
      valgrind,
      '--leak-check=full',
      '--errors-for-leak-kinds=definite',
      '--error-exitcode=1',
      '--quiet',
    ],
    timeout_multiplier: 8,
  )
endif

subdir('src')
subdir('tests')

# Packaging and install rules (PLAN.md sections 4, 19 M8, and 21).
install_man('man/v380-restreamer.1')
install_data(
  'packaging/v380-restreamer.conf.example',
  install_dir: get_option('datadir') / 'doc' / 'v380-restreamer',
)
systemd_dep = dependency('systemd', required: false)
systemd_unit_dir = get_option('systemd_unit_dir')
if systemd_unit_dir == ''
  if systemd_dep.found()
    systemd_unit_dir = systemd_dep.get_variable(pkgconfig: 'systemdsystemunitdir')
  else
    systemd_unit_dir = get_option('prefix') / 'lib' / 'systemd' / 'system'
  endif
endif
sysusers_dir = ''
if systemd_dep.found()
  sysusers_dir = systemd_dep.get_variable(pkgconfig: 'sysusersdir',
                                          default_value: '')
endif
if sysusers_dir == ''
  sysusers_dir = get_option('prefix') / 'lib' / 'sysusers.d'
endif
install_data(
  'packaging/systemd/v380-restreamer.service',
  install_dir: systemd_unit_dir,
)
install_data(
  'packaging/sysusers/v380-restreamer.conf',
  install_dir: sysusers_dir,
)
